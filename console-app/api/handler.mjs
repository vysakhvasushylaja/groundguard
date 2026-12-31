import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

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

function respond(statusCode, contentType, body, extra = {}) {
  const isBuffer = Buffer.isBuffer(body);
  return {
    statusCode,
    headers: { ...SECURITY_HEADERS, "Content-Type": contentType, ...extra },
    body: isBuffer ? body.toString("base64") : body,
    isBase64Encoded: isBuffer,
  };
}

function json(statusCode, data, extra = {}) {
  return respond(statusCode, "application/json; charset=utf-8", JSON.stringify(data), extra);
}

function api(pathname) {
  if (pathname === "/api/health") {
    return json(200, {
      status: "ok",
      service: "groundguard-console",
      time: new Date().toISOString(),
    });
  }
  return json(404, { error: "not found" });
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

export function createHandler(publicDir) {
  const root = path.resolve(publicDir);
  return async function handler(event) {
    const method = event?.requestContext?.http?.method ?? "GET";
    if (method !== "GET" && method !== "HEAD") {
      return json(405, { error: "method not allowed" }, { Allow: "GET, HEAD" });
    }
    let pathname;
    try {
      pathname = decodeURIComponent(event?.rawPath ?? "/");
    } catch {
      return json(400, { error: "bad request" });
    }
    if (pathname.includes("\0")) return json(400, { error: "bad request" });
    if (pathname === "/api" || pathname.startsWith("/api/")) return api(pathname);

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

export const handler = createHandler(
  path.join(path.dirname(fileURLToPath(import.meta.url)), "public"),
);
