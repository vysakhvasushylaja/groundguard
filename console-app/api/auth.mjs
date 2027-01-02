import { normalizeRole } from "./roles.mjs";
import crypto from "node:crypto";
import { promisify } from "node:util";

const scrypt = promisify(crypto.scrypt);
const N = 65536;
const R = 8;
const P = 2;
const KEYLEN = 32;
const MAXMEM = 160 * 1024 * 1024;

export const MAX_FAILURES = 5;
export const LOCK_SECONDS = 15 * 60;
export const SESSION_SECONDS = 8 * 3600;
export const MIN_PASSWORD = 14;

export async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const key = await scrypt(password, salt, KEYLEN, { N, r: R, p: P, maxmem: MAXMEM });
  return ["scrypt", N, R, P, salt.toString("base64"), key.toString("base64")].join("$");
}

export async function verifyPassword(password, stored) {
  const parts = String(stored).split("$");
  if (parts.length !== 6 || parts[0] !== "scrypt") return false;
  const [, n, r, p, saltB64, keyB64] = parts;
  const expected = Buffer.from(keyB64, "base64");
  const key = await scrypt(password, Buffer.from(saltB64, "base64"), expected.length, {
    N: Number(n),
    r: Number(r),
    p: Number(p),
    maxmem: MAXMEM,
  });
  return crypto.timingSafeEqual(key, expected);
}

let dummy;
async function dummyHash() {
  dummy ??= await hashPassword("not-a-real-password");
  return dummy;
}

export const newToken = () => crypto.randomBytes(32).toString("base64url");

export const sidHash = (sid) => crypto.createHash("sha256").update(sid).digest("hex");

export function parseCookies(header = "") {
  const out = {};
  for (const part of header.split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

const USERNAME_RE = /^[a-z0-9._-]{3,64}$/;

export function createAuth({ store, now = () => Math.floor(Date.now() / 1000) }) {
  async function login(username, password) {
    const name = String(username ?? "").toLowerCase();
    const pw = String(password ?? "");
    const valid = USERNAME_RE.test(name) && pw.length > 0 && pw.length <= 256;
    const user = valid ? await store.getUser(name) : null;
    const t = now();
    const locked = Boolean(user && user.locked_until > t);
    const matches = await verifyPassword(pw, user ? user.pw_hash : await dummyHash());

    const disabled = Boolean(user?.disabled);
    if (user && matches && !locked && !disabled) {
      await store.clearFailures(name);
      const sid = newToken();
      const csrf = newToken();
      const role = normalizeRole(user.role);
      await store.putSession({
        sid_hash: sidHash(sid),
        username: name,
        role,
        csrf,
        created_at: t,
        expires_at: t + SESSION_SECONDS,
      });
      return {
        ok: true,
        sid,
        csrf,
        username: name,
        role,
        must_change: Boolean(user.must_change_password),
        maxAge: SESSION_SECONDS,
      };
    }

    if (user && !locked) {
      const count = await store.recordFailure(name);
      if (count >= MAX_FAILURES) await store.lock(name, t + LOCK_SECONDS);
    }
    return {
      ok: false,
      reason: locked ? "locked" : disabled ? "disabled" : user ? "bad_password" : "unknown_user",
    };
  }

  async function session(sid) {
    if (!sid) return null;
    const s = await store.getSession(sidHash(sid));
    if (!s || s.expires_at <= now()) return null;
    const user = await store.getUser(s.username);
    if (!user || user.disabled) return null;
    if ((user.pw_changed_at ?? 0) > s.created_at) return null;
    return {
      ...s,
      role: normalizeRole(user.role),
      must_change: Boolean(user.must_change_password),
    };
  }

  async function logout(sid) {
    if (sid) await store.deleteSession(sidHash(sid));
  }

  function passwordProblem(next, username) {
    if (typeof next !== "string" || next.length < MIN_PASSWORD || next.length > 256) {
      return "Password must be 14 to 256 characters.";
    }
    if (next.toLowerCase().includes(username)) return "Password must not contain the username.";
    return null;
  }

  async function changePassword(sid, current, next) {
    const s = await session(sid);
    if (!s) return { ok: false, reason: "no_session" };
    const user = await store.getUser(s.username);
    const t = now();
    if (user.locked_until > t) return { ok: false, reason: "locked" };
    const cur = String(current ?? "");
    if (!(await verifyPassword(cur, user.pw_hash))) {
      const count = await store.recordFailure(s.username);
      if (count >= MAX_FAILURES) await store.lock(s.username, t + LOCK_SECONDS);
      return { ok: false, reason: "bad_current" };
    }
    const problem = passwordProblem(next, s.username);
    if (problem) return { ok: false, reason: "policy", message: problem };
    if (next === cur) {
      return { ok: false, reason: "policy", message: "New password must differ from the current one." };
    }
    await store.setPassword(s.username, await hashPassword(next), t);
    await store.deleteSession(sidHash(sid));
    const fresh = newToken();
    const csrf = newToken();
    const role = normalizeRole(user.role);
    await store.putSession({
      sid_hash: sidHash(fresh),
      username: s.username,
      role,
      csrf,
      created_at: t,
      expires_at: t + SESSION_SECONDS,
    });
    return { ok: true, sid: fresh, csrf, username: s.username, role, maxAge: SESSION_SECONDS };
  }

  return { login, session, logout, changePassword };
}
