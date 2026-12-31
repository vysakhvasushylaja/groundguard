import test from "node:test";
import assert from "node:assert/strict";
import { mkdir, mkdtemp, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { createHandler } from "./handler.mjs";

async function makeHandler() {
  const base = await mkdtemp(path.join(os.tmpdir(), "gg-console-"));
  const pub = path.join(base, "public");
  await mkdir(pub);
  await writeFile(path.join(pub, "index.html"), "<h1>home</h1>");
  await writeFile(path.join(pub, "app.js"), "console.log(1)");
  await writeFile(path.join(base, "secret.txt"), "TOP SECRET");
  return createHandler(pub);
}

const get = (rawPath, method = "GET") => ({
  rawPath,
  requestContext: { http: { method } },
});

test("health returns ok with security headers", async () => {
  const res = await (await makeHandler())(get("/api/health"));
  assert.equal(res.statusCode, 200);
  assert.equal(JSON.parse(res.body).status, "ok");
  assert.match(res.headers["Content-Security-Policy"], /frame-ancestors 'none'/);
  assert.equal(res.headers["X-Content-Type-Options"], "nosniff");
});

test("unknown api path is 404", async () => {
  const res = await (await makeHandler())(get("/api/nope"));
  assert.equal(res.statusCode, 404);
});

test("POST is rejected", async () => {
  const res = await (await makeHandler())(get("/api/health", "POST"));
  assert.equal(res.statusCode, 405);
});

test("static files and SPA fallback", async () => {
  const h = await makeHandler();
  assert.match((await h(get("/"))).body, /home/);
  const js = await h(get("/app.js"));
  assert.match(js.headers["Content-Type"], /javascript/);
  assert.match((await h(get("/some/route"))).body, /home/);
  assert.equal((await h(get("/missing.js"))).statusCode, 404);
});

test("path traversal never leaks files outside public", async () => {
  const h = await makeHandler();
  const attempts = [
    "/../secret.txt",
    "/%2e%2e/secret.txt",
    "/..%2fsecret.txt",
    "/a/../../secret.txt",
    "/%00",
  ];
  for (const p of attempts) {
    const res = await h(get(p));
    assert.ok(res.statusCode === 404 || res.statusCode === 400, p);
    assert.ok(!res.body.includes("TOP SECRET"), p);
  }
});

test("error responses also carry security headers", async () => {
  const res = await (await makeHandler())(get("/missing.js"));
  assert.ok(res.headers["Strict-Transport-Security"]);
});
