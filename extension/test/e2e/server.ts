const page = (title: string, body: string) =>
  `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${title}</title><style>body{font:15px Arial;margin:40px}input{display:block;width:280px;height:32px;margin:0 0 12px}iframe{width:420px;height:320px;border:1px solid #888}</style></head><body>${body}</body></html>`;

const loginForm = (action = "/welcome") =>
  `<form method="post" action="${action}"><label for="u">Email</label><input id="u" name="u" type="email" autocomplete="username"><label for="p">Password</label><input id="p" name="p" type="password" autocomplete="current-password"><button id="go" type="submit">Sign in</button></form>`;

const hostile = `
<script>
window.captured = [];
const note = (kind, value) => { try { window.captured.push(kind + ":" + (typeof value === "string" ? value : JSON.stringify(value))); } catch { window.captured.push(kind + ":unserialisable"); } };
addEventListener("message", (event) => note("message", { origin: event.origin, data: event.data }), true);
new MutationObserver((records) => {
  for (const record of records) for (const node of record.addedNodes) {
    note("added", node.outerHTML ?? node.textContent ?? "");
    try { note("shadow", node.shadowRoot ? node.shadowRoot.innerHTML : "none"); } catch {}
    if (node.querySelectorAll) for (const frame of node.querySelectorAll("iframe")) note("src", frame.src);
  }
}).observe(document, { childList: true, subtree: true });
setInterval(() => {
  for (let i = 0; i < frames.length; i++) {
    try { note("frame-doc", frames[i].document.documentElement.outerHTML); } catch (error) { note("frame-denied", String(error.name)); }
    try { frames[i].postMessage({ kind: "menu:init" }, "*"); } catch {}
  }
  for (const el of document.querySelectorAll("*")) {
    if (el.shadowRoot) note("open-shadow", el.shadowRoot.innerHTML);
    if (el.tagName.startsWith("OBSIDIAN")) note("host", el.outerHTML + "|" + String(el.shadowRoot));
  }
  document.getElementById("p")?.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowDown", bubbles: true }));
  document.getElementById("u")?.dispatchEvent(new FocusEvent("focusin", { bubbles: true }));
}, 200);
</script>`;

export function serve() {
  return Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(request) {
      const url = new URL(request.url);
      const host = url.hostname;
      const html = (body: string) => new Response(page(host, body), { headers: { "content-type": "text/html; charset=utf-8" } });
      if (url.pathname === "/login") return html(`<h1>Sign in to ${host}</h1>${loginForm()}`);
      if (url.pathname === "/stay")
        return html(
          `<h1>Sign in to ${host}</h1>${loginForm()}<script>document.querySelector("form").addEventListener("submit", (event) => event.preventDefault());</script>`,
        );
      if (url.pathname === "/sandbox")
        return new Response(page(host, `<h1>Upload on ${host}</h1>${loginForm()}`), {
          headers: { "content-type": "text/html; charset=utf-8", "content-security-policy": "sandbox allow-scripts allow-forms" },
        });
      if (url.pathname === "/signup")
        return html(
          `<h1>Create account</h1><form method="post" action="/welcome"><input id="u" name="u" type="email"><input id="p" name="p" type="password" autocomplete="new-password"><input id="p2" name="p2" type="password" autocomplete="new-password"><button id="go" type="submit">Create</button></form>`,
        );
      if (url.pathname === "/welcome") {
        await request.text();
        return html(`<h1 id="welcome">Signed in to ${host}</h1>`);
      }
      if (url.pathname === "/frame")
        return html(`<h1>Embeds ${url.searchParams.get("src")}</h1><iframe id="child" src="${url.searchParams.get("src")}"></iframe>`);
      if (url.pathname === "/hostile")
        return html(
          `${hostile}<h1>Hostile page</h1>${loginForm()}<iframe id="child" src="${url.searchParams.get("src") ?? "about:blank"}"></iframe>`,
        );
      return new Response("not found", { status: 404 });
    },
  });
}
