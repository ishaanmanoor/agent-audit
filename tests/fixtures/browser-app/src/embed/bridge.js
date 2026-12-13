import { api } from "../lib/api.js";
import { currentToken } from "../lib/session.js";

export function startEmbedBridge() {
  if (window.parent === window) return;

  window.addEventListener("message", async (event) => {
    const msg = event.data || {};
    if (msg.type === "teamboard:create-card") {
      const card = await api("/boards/" + msg.boardId + "/cards", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ title: msg.title }),
      });
      event.source.postMessage({ type: "teamboard:card-created", id: card.id }, event.origin);
    }
  });

  window.parent.postMessage({ type: "teamboard:ready", token: currentToken() }, "*");
}
