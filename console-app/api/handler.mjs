import crypto from "node:crypto";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseCookies } from "./auth.mjs";

const COOKIE = "__Host-gg_session";
const MAX_BODY = 2048;

const SECURITY_HEADERS = {
  "Content-Security-Policy":
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
    "connect-src 'self'; object-src 'none'; base-uri 'none'; " +
    "frame-ancestors 'none'; form-action 'self'",
  "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Cross-Origin-Opener-Policy": "same-origin",
  "Cache-Control": "no-store",
};

const TEXT_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".txt": "text/plain; charset=utf-8",
};

const BINARY_TYPES = {
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".woff2": "font/woff2",
};

function respond(statusCode, contentType, body, extra = {}, cookies = []) {
  const isBuffer = Buffer.isBuffer(body);
  const res = {
    statusCode,
    headers: { ...SECURITY_HEADERS, "Content-Type": contentType, ...extra },
    body: isBuffer ? body.toString("base64") : body,
    isBase64Encoded: isBuffer,
  };
  if (cookies.length > 0) res.cookies = cookies;
  return res;
}

function json(statusCode, data, extra = {}, cookies = []) {
  return respond(statusCode, "application/json; charset=utf-8", JSON.stringify(data), extra, cookies);
}

const header = (event, name) => event.headers?.[name];

function sameOrigin(event) {
  const origin = header(event, "origin");
  const host = header(event, "host");
  return Boolean(origin && host && origin === "https://" + host);
}

function isJson(event) {
  return String(header(event, "content-type") ?? "").toLowerCase().startsWith("application/json");
}

function readJson(event) {
  let raw = event.body ?? "";
  if (event.isBase64Encoded) raw = Buffer.from(raw, "base64").toString("utf8");
  if (raw.length === 0 || raw.length > MAX_BODY) return null;
  try {
    const value = JSON.parse(raw);
    return value && typeof value === "object" ? value : null;
  } catch {
    return null;
  }
}

function safeEqual(a, b) {
  const x = Buffer.from(String(a ?? ""));
  const y = Buffer.from(String(b ?? ""));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

function sessionCookie(sid, maxAge) {
  return COOKIE + "=" + sid + "; Path=/; Max-Age=" + maxAge + "; HttpOnly; Secure; SameSite=Strict";
}

function createApi({ auth, log }) {
  const ip = (event) => event.requestContext?.http?.sourceIp;
  const sidOf = (event) => parseCookies((event.cookies ?? []).join("; "))[COOKIE];

  async function login(event) {
    if (!sameOrigin(event) || !isJson(event)) return json(403, { error: "forbidden" });
    const body = readJson(event);
    if (!body) return json(400, { error: "bad request" });
    const r = await auth.login(body.username, body.password);
    if (!r.ok) {
      log({ event: "login_failed", reason: r.reason, ip: ip(event) });
      return json(401, { error: "invalid credentials" });
    }
    log({ event: "login_ok", user: r.username, ip: ip(event) });
    return json(200, { username: r.username, role: r.role, must_change: r.must_change, csrf: r.csrf }, {}, [sessionCookie(r.sid, r.maxAge)]);
  }

  async function me(event) {
    const s = await auth.session(sidOf(event));
    if (!s) return json(401, { error: "not signed in" });
    return json(200, { username: s.username, role: s.role, must_change: s.must_change, csrf: s.csrf });
  }

  async function logout(event) {
    if (!sameOrigin(event)) return json(403, { error: "forbidden" });
    const sid = sidOf(event);
    const s = await auth.session(sid);
    if (!s) return json(401, { error: "not signed in" });
    if (!safeEqual(header(event, "x-csrf-token"), s.csrf)) return json(403, { error: "forbidden" });
    await auth.logout(sid);
    log({ event: "logout", user: s.username, ip: ip(event) });
    return json(200, { ok: true }, {}, [sessionCookie("", 0)]);
  }

  async function password(event) {
    if (!sameOrigin(event) || !isJson(event)) return json(403, { error: "forbidden" });
    const sid = sidOf(event);
    const s = await auth.session(sid);
    if (!s) return json(401, { error: "not signed in" });
    if (!safeEqual(header(event, "x-csrf-token"), s.csrf)) return json(403, { error: "forbidden" });
    const body = readJson(event);
    if (!body) return json(400, { error: "bad request" });
    const r = await auth.changePassword(sid, body.current, body.next);
    if (!r.ok) {
      log({ event: "password_change_failed", reason: r.reason, user: s.username, ip: ip(event) });
      if (r.reason === "policy") return json(400, { error: r.message });
      if (r.reason === "locked") return json(429, { error: "try again later" });
      if (r.reason === "no_session") return json(401, { error: "not signed in" });
      return json(403, { error: "current password is incorrect" });
    }
    log({ event: "password_changed", user: r.username, ip: ip(event) });
    return json(
      200,
      { username: r.username, role: r.role, must_change: false, csrf: r.csrf },
      {},
      [sessionCookie(r.sid, r.maxAge)],
    );
  }

  const routes = {
    "/api/login": { method: "POST", fn: login },
    "/api/logout": { method: "POST", fn: logout },
    "/api/password": { method: "POST", fn: password },
    "/api/me": { method: "GET", fn: me },
  };

  return async function api(event, pathname, method) {
    if (pathname === "/api/health") {
      if (method !== "GET" && method !== "HEAD") {
        return json(405, { error: "method not allowed" }, { Allow: "GET, HEAD" });
      }
      return json(200, {
        status: "ok",
        service: "groundguard-console",
        time: new Date().toISOString(),
      });
    }
    const route = Object.hasOwn(routes, pathname) ? routes[pathname] : null;
    if (!route) return json(404, { error: "not found" });
    if (method !== route.method) {
      return json(405, { error: "method not allowed" }, { Allow: route.method });
    }
    if (!auth) return json(503, { error: "auth not configured" });
    return route.fn(event);
  };
}

async function tryRead(file) {
  try {
    return await readFile(file);
  } catch {
    return null;
  }
}

function fileResponse(file, buf, method) {
  const ext = path.extname(file).toLowerCase();
  const textType = TEXT_TYPES[ext];
  const type = textType || BINARY_TYPES[ext] || "application/octet-stream";
  if (method === "HEAD") return respond(200, type, "");
  return respond(200, type, textType ? buf.toString("utf8") : buf);
}

export function createHandler(publicDir, { auth, log = (e) => console.log(JSON.stringify(e)) } = {}) {
  const root = path.resolve(publicDir);
  const api = createApi({ auth, log });
  return async function handler(event) {
    const method = event?.requestContext?.http?.method ?? "GET";
    let pathname;
    try {
      pathname = decodeURIComponent(event?.rawPath ?? "/");
    } catch {
      return json(400, { error: "bad request" });
    }
    if (pathname.includes("\0")) return json(400, { error: "bad request" });

    if (pathname === "/api" || pathname.startsWith("/api/")) {
      try {
        return await api(event, pathname, method);
      } catch (err) {
        log({ event: "error", message: String(err?.message ?? err).slice(0, 300) });
        return json(500, { error: "internal error" });
      }
    }

    if (method !== "GET" && method !== "HEAD") {
      return json(405, { error: "method not allowed" }, { Allow: "GET, HEAD" });
    }
    const rel = pathname === "/" ? "index.html" : pathname.replace(/^\/+/, "");
    const file = path.resolve(root, rel);
    if (!file.startsWith(root + path.sep)) return json(404, { error: "not found" });

    const buf = await tryRead(file);
    if (buf) return fileResponse(file, buf, method);
    if (path.extname(file) === "") {
      const indexFile = path.join(root, "index.html");
      const index = await tryRead(indexFile);
      if (index) return fileResponse(indexFile, index, method);
    }
    return json(404, { error: "not found" });
  };
}

let prod;
export async function handler(event) {
  if (!prod) {
    const { createAuth } = await import("./auth.mjs");
    const { createDynamoStore } = await import("./store.mjs");
    const publicDir = path.join(path.dirname(fileURLToPath(import.meta.url)), "public");
    prod = createHandler(publicDir, { auth: createAuth({ store: createDynamoStore() }) });
  }
  return prod(event);
}
