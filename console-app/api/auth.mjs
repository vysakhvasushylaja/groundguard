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

    if (user && matches && !locked) {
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
      return { ok: true, sid, csrf, username: name, role, maxAge: SESSION_SECONDS };
    }

    if (user && !locked) {
      const count = await store.recordFailure(name);
      if (count >= MAX_FAILURES) await store.lock(name, t + LOCK_SECONDS);
    }
    return { ok: false, reason: locked ? "locked" : user ? "bad_password" : "unknown_user" };
  }

  async function session(sid) {
    if (!sid) return null;
    const s = await store.getSession(sidHash(sid));
    if (!s || s.expires_at <= now()) return null;
    return { ...s, role: normalizeRole(s.role) };
  }

  async function logout(sid) {
    if (sid) await store.deleteSession(sidHash(sid));
  }

  return { login, session, logout };
}
