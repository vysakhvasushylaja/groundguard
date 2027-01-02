async function request(path, { method = "GET", body, csrf } = {}) {
  const headers = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (csrf) headers["X-CSRF-Token"] = csrf;
  let res;
  try {
    res = await fetch(path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: "same-origin",
    });
  } catch {
    return { ok: false, status: 0, data: null };
  }
  let data = null;
  try {
    data = await res.json();
  } catch {
    data = null;
  }
  return { ok: res.ok, status: res.status, data };
}

export const getHealth = () => request("/api/health");
export const getMe = () => request("/api/me");
export const login = (username, password) =>
  request("/api/login", { method: "POST", body: { username, password } });
export const logout = (csrf) => request("/api/logout", { method: "POST", csrf });

export const changePassword = (csrf, current, next) =>
  request("/api/password", { method: "POST", body: { current, next }, csrf });
