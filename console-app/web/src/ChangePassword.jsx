import { useState } from "react";
import { changePassword } from "./api.js";

export default function ChangePassword({ user, onDone, onSignOut }) {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [again, setAgain] = useState("");
  const [show, setShow] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(event) {
    event.preventDefault();
    setError("");
    if (next !== again) {
      setError("The new passwords do not match.");
      return;
    }
    setBusy(true);
    const r = await changePassword(user.csrf, current, next);
    setBusy(false);
    setCurrent("");
    if (r.ok) {
      setNext("");
      setAgain("");
      setShow(false);
      onDone(r.data);
      return;
    }
    if (r.status === 400 && r.data && r.data.error) setError(r.data.error);
    else if (r.status === 403) setError("The current password is incorrect.");
    else if (r.status === 429) setError("Too many attempts. Try again later.");
    else setError("Could not change the password (" + r.status + ").");
  }

  const type = show ? "text" : "password";
  return (
    <form className="card" onSubmit={submit}>
      <h2>Set a new password</h2>
      <p className="muted">
        Signed in as {user.username}. Choose a new password of at least 14 characters to continue.
      </p>
      <label>
        Current password
        <input
          type={type}
          value={current}
          onChange={(e) => setCurrent(e.target.value)}
          autoComplete="current-password"
          required
        />
      </label>
      <label>
        New password
        <input
          type={type}
          value={next}
          onChange={(e) => setNext(e.target.value)}
          autoComplete="new-password"
          minLength={14}
          required
        />
      </label>
      <label>
        Repeat new password
        <input
          type={type}
          value={again}
          onChange={(e) => setAgain(e.target.value)}
          autoComplete="new-password"
          minLength={14}
          required
        />
      </label>
      <label className="check">
        <input type="checkbox" checked={show} onChange={(e) => setShow(e.target.checked)} />
        Show passwords
      </label>
      {error && (
        <p className="bad" role="alert">
          {error}
        </p>
      )}
      <button type="submit" disabled={busy}>
        {busy ? "Saving..." : "Save new password"}
      </button>
      <button type="button" className="ghost" onClick={onSignOut}>
        Sign out
      </button>
    </form>
  );
}
