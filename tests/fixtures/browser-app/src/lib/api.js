import { currentToken } from "./session.js";

export async function api(path, options = {}) {
  const res = await fetch("https://api.teamboard.example" + path, {
    ...options,
    headers: { ...(options.headers || {}), Authorization: "Bearer " + currentToken() },
  });
  if (!res.ok) throw new Error("Request failed: " + res.status);
  return res.json();
}
