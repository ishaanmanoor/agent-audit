export function showWelcome(el) {
  const params = new URLSearchParams(window.location.search);
  const name = params.get("invitedBy");
  if (name) el.textContent = "You were invited by " + name + ". Create an account to join the board.";
}
