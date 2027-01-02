export function memoryStore(users) {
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
    setPassword: async (u, hash, t, mustChange = false) => {
      Object.assign(users.get(u), {
        pw_hash: hash,
        pw_changed_at: t,
        must_change_password: mustChange,
        failed_count: 0,
        locked_until: 0,
      });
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
