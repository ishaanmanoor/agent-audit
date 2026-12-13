const KEY = "teamboard:prefs";

export function loadPreferences() {
  try {
    return JSON.parse(localStorage.getItem(KEY)) || { theme: "light", density: "comfortable" };
  } catch {
    return { theme: "light", density: "comfortable" };
  }
}

export function savePreferences(prefs) {
  localStorage.setItem(KEY, JSON.stringify({ theme: prefs.theme, density: prefs.density }));
}
