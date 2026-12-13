const BILLING_ORIGIN = "https://billing.teamboard.example";

export function listenForCheckout() {
  const frame = document.getElementById("checkout");
  window.addEventListener("message", (event) => {
    if (event.origin !== BILLING_ORIGIN) return;
    if (!frame || event.source !== frame.contentWindow) return;
    if (event.data && event.data.type === "checkout:complete") {
      window.location.assign("/billing/thanks?plan=" + encodeURIComponent(event.data.plan));
    }
  });
}

export function openCheckout(plan) {
  const frame = document.getElementById("checkout");
  frame.contentWindow.postMessage({ type: "checkout:start", plan }, BILLING_ORIGIN);
}
