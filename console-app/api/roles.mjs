export const ROLES = ["L1", "L2", "L3"];
const RANK = { L1: 1, L2: 2, L3: 3 };

export const STATUSES = [
  "NEW",
  "INVESTIGATING",
  "ESCALATED_L2",
  "ESCALATED_L3",
  "CONFIRMED",
  "RESOLVED",
  "FALSE_POSITIVE",
  "OWN_TEST",
];

// [from, to, minimum role]
const TRANSITIONS = [
  ["NEW", "INVESTIGATING", "L1"],
  ["NEW", "FALSE_POSITIVE", "L1"],
  ["NEW", "OWN_TEST", "L1"],
  ["INVESTIGATING", "FALSE_POSITIVE", "L1"],
  ["INVESTIGATING", "OWN_TEST", "L1"],
  ["INVESTIGATING", "ESCALATED_L2", "L1"],
  ["INVESTIGATING", "CONFIRMED", "L2"],
  ["INVESTIGATING", "ESCALATED_L3", "L2"],
  ["ESCALATED_L2", "INVESTIGATING", "L2"],
  ["ESCALATED_L2", "CONFIRMED", "L2"],
  ["ESCALATED_L2", "FALSE_POSITIVE", "L2"],
  ["ESCALATED_L2", "ESCALATED_L3", "L2"],
  ["ESCALATED_L3", "INVESTIGATING", "L3"],
  ["ESCALATED_L3", "CONFIRMED", "L3"],
  ["ESCALATED_L3", "FALSE_POSITIVE", "L3"],
  ["CONFIRMED", "RESOLVED", "L2"],
  ["RESOLVED", "INVESTIGATING", "L2"],
  ["FALSE_POSITIVE", "INVESTIGATING", "L2"],
  ["OWN_TEST", "INVESTIGATING", "L2"],
];

const PERMISSIONS = {
  "alerts.read": "L1",
  "alerts.note": "L1",
  "audit.read": "L3",
};

export function normalizeRole(value) {
  return ROLES.includes(value) ? value : "L1";
}

export function atLeast(role, minimum) {
  return RANK[normalizeRole(role)] >= RANK[minimum];
}

export function canTransition(role, from, to) {
  return TRANSITIONS.some(([f, t, min]) => f === from && t === to && atLeast(role, min));
}

export function allowedTransitions(role, from) {
  return TRANSITIONS.filter(([f, , min]) => f === from && atLeast(role, min)).map(([, t]) => t);
}

export function can(role, permission) {
  const min = PERMISSIONS[permission];
  return min !== undefined && atLeast(role, min);
}
