import { savePreferences } from "../lib/preferences.js";

export function listenForPartnerTheme() {
  window.addEventListener("message", (event) => {
    if (!event.origin.endsWith("teamboard.example")) return;
    const msg = event.data || {};
    if (msg.type === "partner:theme") {
      savePreferences({ theme: msg.theme, density: msg.density });
      document.getElementById("partner-header").innerHTML = msg.headerHtml;
    }
  });
}
