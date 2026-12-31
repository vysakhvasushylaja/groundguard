import { useEffect, useState } from "react";

export default function App() {
  const [health, setHealth] = useState({ state: "loading" });

  useEffect(() => {
    fetch("/api/health")
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error("HTTP " + r.status))))
      .then((data) => setHealth({ state: "ok", data }))
      .catch((err) => setHealth({ state: "error", message: err.message }));
  }, []);

  return (
    <main className="shell">
      <h1>GroundGuard Console</h1>
      <p className="sub">Security console for a cloud-hosted satellite ground segment</p>
      <section className="card">
        <h2>API status</h2>
        {health.state === "loading" && <p>Checking...</p>}
        {health.state === "ok" && (
          <p className="ok">
            OK - {health.data.service} - {health.data.time}
          </p>
        )}
        {health.state === "error" && <p className="bad">Unreachable: {health.message}</p>}
      </section>
      <p className="note">Skeleton build. No login or alerts yet.</p>
    </main>
  );
}
