import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { createHandler } from "./handler.mjs";
import { createAuth, hashPassword } from "./auth.mjs";
import { memoryStore } from "./testkit.mjs";

const PW = "correct horse battery";
const PW_HASH = await hashPassword(PW);
const HOST = "console.example";

async function setup() {
  const pub = await mkdtemp(path.join(os.tmpdir(), "gg-routes-"));
  await writeFile(path.join(pub, "index.html"), "<h1>x</h1>");
  const users = new Map([["vysakh", { pw_hash: PW_HASH, failed_count: 0, locked_until: 0 }]]);
  const logs = [];
  const auth = createAuth({ store: memoryStore(users) });
  return { h: createHandler(pub, { auth, log: (e) => logs.push(e) }), logs };
}

const req = (rawPath, method, { body, headers = {}, cookies } = {}) => ({
  rawPath,
  cookies,
  body: body === undefined ? undefined : JSON.stringify(body),
  headers: { host: HOST, origin: "https://" + HOST, "content-type": "application/json", ...headers },
  requestContext: { http: { method, sourceIp: "203.0.113.9" } },
});

const login = (h, password = PW) =>
  h(req("/api/login", "POST", { body: { username: "vysakh", password } }));

const cookieOf = (res) => res.cookies[0].split(";")[0];

test("login success sets a hardened cookie", async () => {
  const { h } = await setup();
  const res = await login(h);
  assert.equal(res.statusCode, 200);
  const body = JSON.parse(res.body);
  assert.equal(body.username, "vysakh");
  assert.ok(body.csrf.length > 20);
  const c = res.cookies[0];
  assert.ok(c.startsWith("__Host-gg_session="));
  for (const flag of ["HttpOnly", "Secure", "SameSite=Strict", "Path=/"]) {
    assert.ok(c.includes(flag), flag);
  }
});

test("wrong password and unknown user get the same answer", async () => {
  const { h } = await setup();
  const a = await login(h, "nope");
  const b = await h(req("/api/login", "POST", { body: { username: "nobody", password: "x" } }));
  assert.equal(a.statusCode, 401);
  assert.equal(b.statusCode, 401);
  assert.equal(a.body, b.body);
  assert.equal(a.cookies, undefined);
});

test("login refuses bad origin, missing origin and wrong content type", async () => {
  const { h } = await setup();
  const body = { username: "vysakh", password: PW };
  const evil = await h(req("/api/login", "POST", { body, headers: { origin: "https://evil.example" } }));
  const none = await h(req("/api/login", "POST", { body, headers: { origin: undefined } }));
  const type = await h(req("/api/login", "POST", { body, headers: { "content-type": "text/plain" } }));
  assert.equal(evil.statusCode, 403);
  assert.equal(none.statusCode, 403);
  assert.equal(type.statusCode, 403);
});

test("wrong method and oversized body", async () => {
  const { h } = await setup();
  const get = await h(req("/api/login", "GET"));
  assert.equal(get.statusCode, 405);
  assert.equal(get.headers.Allow, "POST");
  const big = await h(req("/api/login", "POST", { body: { username: "a".repeat(5000), password: "x" } }));
  assert.equal(big.statusCode, 400);
});

test("me needs a session", async () => {
  const { h } = await setup();
  assert.equal((await h(req("/api/me", "GET"))).statusCode, 401);
  const res = await login(h);
  const me = await h(req("/api/me", "GET", { cookies: [cookieOf(res)] }));
  assert.equal(me.statusCode, 200);
  assert.equal(JSON.parse(me.body).csrf, JSON.parse(res.body).csrf);
});

test("logout needs the CSRF token and ends the session", async () => {
  const { h } = await setup();
  const res = await login(h);
  const cookies = [cookieOf(res)];
  const csrf = JSON.parse(res.body).csrf;
  assert.equal((await h(req("/api/logout", "POST", { cookies }))).statusCode, 403);
  const out = await h(req("/api/logout", "POST", { cookies, headers: { "x-csrf-token": csrf } }));
  assert.equal(out.statusCode, 200);
  assert.ok(out.cookies[0].includes("Max-Age=0"));
  assert.equal((await h(req("/api/me", "GET", { cookies }))).statusCode, 401);
});

test("logs never contain passwords", async () => {
  const { h, logs } = await setup();
  await login(h, "nope-secret-guess");
  await login(h);
  const text = JSON.stringify(logs);
  assert.ok(!text.includes("nope-secret-guess"));
  assert.ok(!text.includes(PW));
  assert.ok(text.includes("login_failed"));
});
