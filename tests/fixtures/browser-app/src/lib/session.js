const API_URL = "https://api.teamboard.example";

export async function signIn(email, password) {
  const res = await fetch(API_URL + "/auth/token", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, password }),
  });
  if (!res.ok) throw new Error("Sign-in failed");
  const { access_token, refresh_token } = await res.json();
  localStorage.setItem("access_token", access_token);
  localStorage.setItem("refresh_token", refresh_token);
}

export function currentToken() {
  return localStorage.getItem("access_token");
}

export function signOut() {
  localStorage.removeItem("access_token");
  localStorage.removeItem("refresh_token");
}
