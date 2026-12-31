import test from "node:test";
import assert from "node:assert/strict";
import {
  createAuth,
  hashPassword,
  verifyPassword,
  parseCookies,
  sidHash,
  MAX_FAILURES,
  LOCK_SECONDS,
  SESSION_SECONDS,
} from "./auth.mjs";

function memoryStore(users) {
  const sessions = new Map();
  return {
    sessions,
    getUser: async (u) => users.get(u) ?? null,
    clearFailures: async (u) => {
      const x = users.get(u);
      x.failed_count = 0;
      x.locked_until = 0;
    },
    recordFailure: async (u) => {
      const x = users.get(u);
      x.failed_count = (x.failed_count ?? 0) + 1;
      return x.failed_count;
    },
    lock: async (u, until) => {
      users.get(u).locked_until = until;
    },
    putSession: async (s) => {
      sessions.set(s.sid_hash, s);
    },
    getSession: async (h) => sessions.get(h) ?? null,
    deleteSession: async (h) => {
      sessions.delete(h);
    },
  };
}

async function setup() {
  const pw_hash = await hashPassword("correct horse battery");
  const users = new Map([["vysakh", { pw_hash, failed_count: 0, locked_until: 0 }]]);
  const clock = { t: 1000 };
  const store = memoryStore(users);
  return { store, clock, auth: createAuth({ store, now: () => clock.t }) };
}

test("hash and verify", async () => {
  const h = await hashPassword("s3cret-value");
  assert.ok(h.startsWith("scrypt$"));
  assert.equal(await verifyPassword("s3cret-value", h), true);
  assert.equal(await verifyPassword("wrong", h), false);
  assert.equal(await verifyPassword("x", "garbage"), false);
});

test("same password hashes differently (random salt)", async () => {
  assert.notEqual(await hashPassword("abc12345"), await hashPassword("abc12345"));
});

test("login success stores only the hash of the session id", async () => {
  const { auth, store } = await setup();
  const r = await auth.login("Vysakh", "correct horse battery");
  assert.equal(r.ok, true);
  assert.equal(r.username, "vysakh");
  assert.ok(!store.sessions.has(r.sid));
  assert.ok(store.sessions.has(sidHash(r.sid)));
  assert.equal((await auth.session(r.sid)).username, "vysakh");
});

test("wrong password and unknown user both fail", async () => {
  const { auth } = await setup();
  assert.equal((await auth.login("vysakh", "nope")).ok, false);
  const r = await auth.login("nobody", "whatever");
  assert.equal(r.ok, false);
  assert.equal(r.reason, "unknown_user");
});

test("lockout after repeated failures, even with the right password", async () => {
  const { auth, clock } = await setup();
  for (let i = 0; i < MAX_FAILURES; i++) await auth.login("vysakh", "bad" + i);
  const locked = await auth.login("vysakh", "correct horse battery");
  assert.equal(locked.ok, false);
  assert.equal(locked.reason, "locked");
  clock.t += LOCK_SECONDS + 1;
  assert.equal((await auth.login("vysakh", "correct horse battery")).ok, true);
});

test("session expires and logout deletes it", async () => {
  const { auth, clock } = await setup();
  const a = await auth.login("vysakh", "correct horse battery");
  clock.t += SESSION_SECONDS + 1;
  assert.equal(await auth.session(a.sid), null);
  const b = await auth.login("vysakh", "correct horse battery");
  await auth.logout(b.sid);
  assert.equal(await auth.session(b.sid), null);
});

test("cookie parsing", () => {
  assert.deepEqual(parseCookies("a=1; b=2"), { a: "1", b: "2" });
  assert.deepEqual(parseCookies(""), {});
});
