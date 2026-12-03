const api = globalThis.browser ?? chrome;
const requestId = location.hash.slice(1);
let chosen = null;
api.runtime.sendMessage({ type: "approval-view", requestId }).then((view) => {
  if (view.missing) return (document.getElementById("what").textContent = "Request expired");
  document.getElementById("what").textContent = `${view.kind === "create" ? "Create a passkey" : "Sign in"} for ${view.rpId} requested by ${view.origin}${view.topOrigin && view.topOrigin !== view.origin ? ` inside ${view.topOrigin}` : ""}${view.user ? ` as ${view.user}` : ""}`;
  const list = document.getElementById("accounts");
  for (const account of view.accounts) {
    const label = document.createElement("label");
    const radio = Object.assign(document.createElement("input"), { type: "radio", name: "account", value: account.credentialId });
    radio.addEventListener("change", () => (chosen = account.credentialId));
    label.append(radio, account.userName);
    list.append(label);
  }
  chosen = view.accounts[0]?.credentialId ?? null;
  document.getElementById("approve").disabled = false;
  document.body.dataset.ready = "1";
});
const decide = (approved) => api.runtime.sendMessage({ type: "decide", requestId, approved, credentialId: chosen }).then(() => window.close());
document.getElementById("approve").addEventListener("click", () => decide(true));
document.getElementById("decline").addEventListener("click", () => decide(false));
setInterval(() => api.runtime.sendMessage({ type: "heartbeat" }).catch(() => {}), 1000);
