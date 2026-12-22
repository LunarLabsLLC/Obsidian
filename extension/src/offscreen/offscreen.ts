chrome.runtime.onMessage.addListener((message, sender, reply) => {
  if (sender.id !== chrome.runtime.id || message?.kind !== "offscreen:clear") return;
  let cleared = false;
  const clear = (event: ClipboardEvent) => {
    if (!event.clipboardData) return;
    event.clipboardData.setData("text/plain", "");
    cleared = true;
    event.preventDefault();
  };
  document.addEventListener("copy", clear, { once: true });
  try {
    reply(document.execCommand("copy") && cleared);
  } finally {
    document.removeEventListener("copy", clear);
  }
});
