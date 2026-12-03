chrome.runtime.onMessage.addListener((message, sender, reply) => {
  if (sender.id !== chrome.runtime.id || message?.kind !== "offscreen:clear") return;
  const clear = (event: ClipboardEvent) => {
    event.clipboardData?.setData("text/plain", "");
    event.preventDefault();
  };
  document.addEventListener("copy", clear, { once: true });
  document.execCommand("copy");
  document.removeEventListener("copy", clear);
  reply(true);
});
