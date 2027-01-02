import { useEffect, useState } from "react";
import { BRAND } from "./brand.js";
import { getHealth, getMe, logout } from "./api.js";
import Login from "./Login.jsx";
import ChangePassword from "./ChangePassword.jsx";

function Mark() {
  return (
    <svg className="mark" viewBox="0 0 32 32" aria-hidden="true">
      <circle cx="16" cy="16" r="13" fill="none" stroke="currentColor" strokeWidth="2" />
      <circle cx="16" cy="16" r="6" fill="none" stroke="currentColor" strokeWidth="2" />
      <circle cx="16" cy="16" r="2" fill="currentColor" />
    </svg>
  );
}

function Brand() {
  return (
    <div className="brand">
      <Mark />
      <span className="brand-name">{BRAND.name}</span>
      <span className="brand-sub">{BRAND.tagline}</span>
    </div>
  );
}

function ApiStatus() {
  const [h, setH] = useState({ state: "loading" });
  useEffect(() => {
    getHealth().then((r) =>
      setH(r.ok ? { state: "ok", data: r.data } : { state: "error", status: r.status }),
    );
  }, []);
  return (
    <section className="card stat">
      <h2>API</h2>
      {h.state === "loading" && <p className="value muted">Checking</p>}
      {h.state === "ok" && (
        <>
          <p className="value">
            <span className="dot ok" /> Online
          </p>
          <p className="hint">{h.data.service}</p>
        </>
      )}
      {h.state === "error" && (
        <p className="value">
          <span className="dot bad" /> Unreachable ({h.status})
        </p>
      )}
    </section>
  );
}

function Soon({ title, text }) {
  return (
    <section className="card stat">
      <h2>{title}</h2>
      <p className="value muted">Not connected</p>
      <p className="hint">{text}</p>
    </section>
  );
}

const NAV = [
  { label: "Overview", active: true },
  { label: "Alerts" },
  { label: "Nodes" },
  { label: "Audit log" },
];

export default function App() {
  const [session, setSession] = useState({ state: "loading" });

  useEffect(() => {
    getMe().then((r) => setSession(r.ok ? { state: "in", user: r.data } : { state: "out" }));
  }, []);

  async function signOut() {
    await logout(session.user.csrf);
    setSession({ state: "out" });
  }

  if (session.state === "loading") return <div className="auth muted">Loading</div>;

  if (session.state === "out") {
    return (
      <div className="auth">
        <Brand />
        <Login onSignedIn={(user) => setSession({ state: "in", user })} />
        <p className="foot">{BRAND.platform} platform. Authorised users only.</p>
      </div>
    );
  }

  if (session.user.must_change) {
    return (
      <div className="auth">
        <Brand />
        <ChangePassword
          user={session.user}
          onDone={(user) => setSession({ state: "in", user })}
          onSignOut={signOut}
        />
      </div>
    );
  }

  return (
    <div className="app">
      <header className="topbar">
        <Brand />
        <div className="topbar-right">
          <span className="user">{session.user.username} · {session.user.role}</span>
          <button className="ghost" onClick={signOut}>
            Sign out
          </button>
        </div>
      </header>
      <div className="body">
        <nav className="side" aria-label="Main">
          {NAV.map((n) => (
            <button
              key={n.label}
              className={"nav" + (n.active ? " active" : "")}
              disabled={!n.active}
            >
              {n.label}
              {!n.active && <span className="soon">soon</span>}
            </button>
          ))}
        </nav>
        <main className="content">
          <h1>Overview</h1>
          <p className="muted lead">Security posture of the ground segment.</p>
          <div className="grid">
            <ApiStatus />
            <Soon title="Open alerts" text="Alert queue arrives in the next build." />
            <Soon title="Ground nodes" text="Node health arrives after the alert queue." />
          </div>
          <section className="card">
            <h2>Alert queue</h2>
            <p className="empty">No alerts are shown yet. Detections already flow into the database.</p>
          </section>
        </main>
      </div>
    </div>
  );
}
