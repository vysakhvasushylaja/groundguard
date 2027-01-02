import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { createHandler } from "./handler.mjs";
import { createAuth, hashPassword } from "./auth.mjs";
import { memoryStore } from "./testkit.mjs";

const PW = "correct horse battery";
const NEW_PW = "another long passphrase here";
const PW_HASH = await hashPassword(PW);
const HOST = "console.example";

async function setup(extra = {}) {
  const pub = await mkdtemp(path.join(os.tmpdir(), "gg-pw-"));
  await writeFile(path.join(pub, "index.html"), "<h1>x</h1>");
  const users = new Map([
    ["vysakh", { pw_hash: PW_HASH, failed_count: 0, locked_until: 0, role: "L1", ...extra }],
  ]);
  let clock = 1_000_000;
  const auth = createAuth({ store: memoryStore(users), now: () => clock });
  return {
    h: createHandler(pub, { auth, log: () => {} }),
    users,
    tick: (seconds) => {
      clock += seconds;
    },
  };
}

const req = (rawPath, method, { body, headers = {}, cookie } = {}) => ({
  rawPath,
  cookies: cookie ? [cookie] : undefined,
  body: body === undefined ? undefined : JSON.stringify(body),
  headers: { host: HOST, origin: "https://" + HOST, "content-type": "application/json", ...headers },
  requestContext: { http: { method, sourceIp: "203.0.113.9" } },
});

async function signIn(h, password = PW) {
  const res = await h(req("/api/login", "POST", { body: { username: "vysakh", password } }));
  return {
    res,
    body: res.statusCode === 200 ? JSON.parse(res.body) : null,
    cookie: res.cookies?.[0]?.split(";")[0],
  };
}

const me = (h, cookie) => h(req("/api/me", "GET", { cookie }));

const change = (h, s, current, next, csrf = s.body.csrf) =>
  h(
    req("/api/password", "POST", {
      body: { current, next },
      cookie: s.cookie,
      headers: csrf ? { "x-csrf-token": csrf } : {},
    }),
  );

test("must_change_password is reported at login and by /api/me", async () => {
  const { h } = await setup({ must_change_password: true });
  const s = await signIn(h);
  assert.equal(s.body.must_change, true);
  assert.equal(JSON.parse((await me(h, s.cookie)).body).must_change, true);
});

test("changing the password rotates the session and ends the old one", async () => {
  const { h } = await setup({ must_change_password: true });
  const s = await signIn(h);
  const res = await change(h, s, PW, NEW_PW);
  assert.equal(res.statusCode, 200);
  assert.equal(JSON.parse(res.body).must_change, false);
  const fresh = res.cookies[0].split(";")[0];
  assert.notEqual(fresh, s.cookie);
  assert.equal((await me(h, s.cookie)).statusCode, 401);
  assert.equal((await me(h, fresh)).statusCode, 200);
  assert.equal((await signIn(h, PW)).res.statusCode, 401);
  assert.equal((await signIn(h, NEW_PW)).res.statusCode, 200);
});

test("a password change logs out the user's other sessions", async () => {
  const { h, tick } = await setup();
  const a = await signIn(h);
  const b = await signIn(h);
  tick(5);
  assert.equal((await change(h, a, PW, NEW_PW)).statusCode, 200);
  assert.equal((await me(h, b.cookie)).statusCode, 401);
});

test("a wrong current password is refused and counted as a failure", async () => {
  const { h, users } = await setup();
  const s = await signIn(h);
  const res = await change(h, s, "not the password", NEW_PW);
  assert.equal(res.statusCode, 403);
  assert.equal(users.get("vysakh").failed_count, 1);
});

test("weak, reused or non-string new passwords are refused", async () => {
  const { h } = await setup();
  const s = await signIn(h);
  for (const next of ["short", "vysakh-is-my-name-now", PW, 42]) {
    assert.equal((await change(h, s, PW, next)).statusCode, 400);
  }
});

test("changing the password needs the CSRF token", async () => {
  const { h } = await setup();
  const s = await signIn(h);
  assert.equal((await change(h, s, PW, NEW_PW, "")).statusCode, 403);
});

test("changing the password needs a session", async () => {
  const { h } = await setup();
  const res = await h(req("/api/password", "POST", { body: { current: PW, next: NEW_PW } }));
  assert.equal(res.statusCode, 401);
});

test("disabling a user ends the open session and blocks login at once", async () => {
  const { h, users } = await setup();
  const s = await signIn(h);
  users.get("vysakh").disabled = true;
  assert.equal((await me(h, s.cookie)).statusCode, 401);
  assert.equal((await signIn(h)).res.statusCode, 401);
});

test("a role change applies to the open session immediately", async () => {
  const { h, users } = await setup();
  const s = await signIn(h);
  assert.equal(JSON.parse((await me(h, s.cookie)).body).role, "L1");
  users.get("vysakh").role = "L3";
  assert.equal(JSON.parse((await me(h, s.cookie)).body).role, "L3");
});
