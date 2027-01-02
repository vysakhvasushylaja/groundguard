import test from "node:test";
import assert from "node:assert/strict";
import { normalizeRole, canTransition, allowedTransitions, can } from "./roles.mjs";

test("missing or invalid role falls back to the lowest role", () => {
  assert.equal(normalizeRole(undefined), "L1");
  assert.equal(normalizeRole("admin"), "L1");
  assert.equal(normalizeRole("L3"), "L3");
});

test("L1 can triage: investigate, close false positives, escalate to L2", () => {
  assert.ok(canTransition("L1", "NEW", "INVESTIGATING"));
  assert.ok(canTransition("L1", "INVESTIGATING", "FALSE_POSITIVE"));
  assert.ok(canTransition("L1", "INVESTIGATING", "ESCALATED_L2"));
});

test("L1 cannot confirm, escalate to L3 or touch L2/L3 queues", () => {
  assert.ok(!canTransition("L1", "INVESTIGATING", "CONFIRMED"));
  assert.ok(!canTransition("L1", "INVESTIGATING", "ESCALATED_L3"));
  assert.ok(!canTransition("L1", "ESCALATED_L2", "CONFIRMED"));
});

test("L2 can confirm and escalate to L3 but not decide an L3 escalation", () => {
  assert.ok(canTransition("L2", "ESCALATED_L2", "CONFIRMED"));
  assert.ok(canTransition("L2", "ESCALATED_L2", "ESCALATED_L3"));
  assert.ok(!canTransition("L2", "ESCALATED_L3", "CONFIRMED"));
});

test("L3 can decide L3 escalations and inherits lower rights", () => {
  assert.ok(canTransition("L3", "ESCALATED_L3", "CONFIRMED"));
  assert.ok(canTransition("L3", "NEW", "OWN_TEST"));
});

test("unknown transitions are refused for every role", () => {
  for (const role of ["L1", "L2", "L3"]) {
    assert.ok(!canTransition(role, "NEW", "RESOLVED"));
    assert.ok(!canTransition(role, "RESOLVED", "NEW"));
    assert.ok(!canTransition(role, "NEW", "NOPE"));
  }
});

test("permissions: audit log only for L3", () => {
  assert.ok(can("L1", "alerts.read"));
  assert.ok(!can("L2", "audit.read"));
  assert.ok(can("L3", "audit.read"));
  assert.ok(!can("L3", "does.not.exist"));
});

test("allowedTransitions lists only what the role may do", () => {
  assert.deepEqual(allowedTransitions("L1", "NEW").sort(), ["FALSE_POSITIVE", "INVESTIGATING", "OWN_TEST"]);
  assert.deepEqual(allowedTransitions("L1", "ESCALATED_L3"), []);
});
