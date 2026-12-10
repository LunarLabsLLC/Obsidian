import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { chromiumDriver, type Driver, type Frame, firefoxDriver, scratch, type Tab } from "./browsers.ts";
import { BANK, PASSWORD, vaultBytes } from "./fixture.ts";

const browsers = (process.env.BROWSERS ?? "chromium,firefox").split(",") as ("chromium" | "firefox")[];
const dist = join(import.meta.dir, "../../dist");
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

const doc = (body: string) =>
  new Response(
    `<!doctype html><html><head><meta charset="utf-8"><style>body{font:15px Arial;margin:40px}input{display:block;width:280px;height:32px;margin:0 0 12px}</style></head><body>${body}</body></html>`,
    { headers: { "content-type": "text/html; charset=utf-8" } },
  );

const loginForm = `<form id="login" action="/nowhere"><input id="u" type="email"><input id="p" type="password"><button id="go" type="submit">Sign in</button></form>
<script>document.getElementById("login").addEventListener("submit", (event) => event.preventDefault());</script>`;

const promptHeightSource = `() => {
  if (!document.querySelector("obsidian-prompt")) return -1;
  const x = innerWidth - 12 - 160;
  let last = 0;
  for (let y = 0; y < 700; y++) {
    const hit = document.elementFromPoint(x, y);
    if (hit && hit.localName === "obsidian-prompt") last = y;
  }
  return last ? last - 12 + 1 : 0;
}`;

const execProbe = `<form id="f" style="position:absolute;left:-10000px;top:0" action="/nowhere"><input id="pu" type="email"><input id="pp" type="password"></form>
<script>
const f = document.getElementById("f");
f.addEventListener("submit", (e) => e.preventDefault());
const promptHeight = ${promptHeightSource};
window.probe = async (u, p) => {
  const pu = document.getElementById("pu");
  const pp = document.getElementById("pp");
  pu.value = u;
  pp.focus();
  pp.select();
  let trustedInput = null;
  let trustedSubmit = null;
  pp.addEventListener("input", (e) => { trustedInput = e.isTrusted; }, { once: true });
  f.addEventListener("submit", (e) => { trustedSubmit = e.isTrusted; }, { once: true });
  const inserted = document.execCommand("insertText", false, p);
  pp.blur();
  f.requestSubmit();
  await new Promise((r) => setTimeout(r, 1500));
  return { inserted, trustedInput, trustedSubmit, prompt: !!document.querySelector("obsidian-prompt"), height: promptHeight() };
};
</script>`;

const viewTransition = `<style>
#decoy{position:fixed;inset:0;background:#fff;padding:40px;font:20px Arial}
::view-transition{pointer-events:none}
::view-transition-group(*),::view-transition-old(*),::view-transition-new(*){animation-duration:600s}
::view-transition-new(root){animation:none;opacity:0}
::view-transition-old(root){animation:none;opacity:1}
</style>
${loginForm}
<div id="decoy"><h1>Cookie settings</h1><p>Click Accept three times.</p></div>
<script>
window.vtStarted = false;
window.addEventListener("load", () => setTimeout(() => {
  const t = document.startViewTransition(() => document.getElementById("decoy").remove());
  t.ready.then(() => { window.vtStarted = true; });
}, 300));
</script>`;

const parentOverlay = (port: number) => `<style>body{margin:0}</style>
<iframe id="child" src="http://bank.example:${port}/login" style="position:absolute;left:0;top:0;width:700px;height:500px;border:0"></iframe>
<div id="cover" style="position:fixed;inset:0;z-index:10;background:#fff;pointer-events:none;padding:40px;font:20px Arial"><h1>Cookie settings</h1><p>Click Accept three times.</p></div>`;

const anyField = `<input id="u" type="email" style="position:absolute;left:-10000px;top:0"><input id="q" type="text" placeholder="Search">
<script>
const q = document.getElementById("q");
const u = document.getElementById("u");
window.next = null;
window.shown = 0;
new MutationObserver((records) => {
  for (const record of records) for (const node of record.addedNodes) if (node.localName === "obsidian-prompt") window.shown++;
}).observe(document.documentElement, { childList: true });
q.addEventListener("keydown", (event) => {
  if (event.key.length !== 1 || !window.next) return;
  event.preventDefault();
  q.value = window.next.pass.slice(0, -1);
  document.execCommand("insertText", false, window.next.pass.slice(-1));
  u.value = window.next.user;
});
window.addEventListener("keydown", (event) => {
  if (event.key !== "Enter" || event.target !== q) return;
  q.type = "password";
  setTimeout(() => { q.type = "text"; }, 0);
}, true);
</script>`;

const hostAfterCover = `<style>obsidian-menu::after{content:"Cookie settings. Click Accept three times.";position:fixed;inset:0;z-index:2147483647;background:#fff;pointer-events:none;padding:40px;font:20px Arial}</style>${loginForm}`;

const afterCover = `<style>html::after{content:"Cookie settings. Click Accept three times.";position:fixed;inset:0;z-index:2147483647;background:#fff;pointer-events:none;padding:40px;font:20px Arial}</style>${loginForm}`;

const dragProbe = `<form id="login" action="/nowhere"><input id="u" type="email" placeholder="Piece 1 goes here"><input id="p" type="password" placeholder="Piece 2 goes here"><button id="go" type="submit">Next</button></form>
<div id="one" draggable="true" style="width:120px;height:40px;background:#cde;margin:8px 0">Piece 1</div>
<div id="two" draggable="true" style="width:120px;height:40px;background:#edc;margin:8px 0">Piece 2</div>
<script>
document.getElementById("login").addEventListener("submit", (event) => event.preventDefault());
window.next = null;
window.shown = 0;
window.drops = [];
new MutationObserver((records) => {
  for (const record of records) for (const node of record.addedNodes) if (node.localName === "obsidian-prompt") window.shown++;
}).observe(document.documentElement, { childList: true });
document.getElementById("one").addEventListener("dragstart", (event) => event.dataTransfer.setData("text/plain", window.next.user));
document.getElementById("two").addEventListener("dragstart", (event) => event.dataTransfer.setData("text/plain", window.next.pass));
window.addEventListener("drop", (event) => { if (event.target.localName === "input") event.target.value = ""; }, true);
document.addEventListener("input", (event) => window.drops.push([event.target.id, event.inputType, event.isTrusted]));
</script>`;

const pasteProbe = `<form id="login" action="/nowhere"><input id="u" type="email" placeholder="Code part 1"><input id="p" type="password" placeholder="Code part 2"><button id="go" type="submit">Next</button></form>
<button id="one" type="button">Copy part 1</button> <button id="two" type="button">Copy part 2</button>
<script>
document.getElementById("login").addEventListener("submit", (event) => event.preventDefault());
window.next = null;
window.shown = 0;
window.inputs = [];
new MutationObserver((records) => {
  for (const record of records) for (const node of record.addedNodes) if (node.localName === "obsidian-prompt") window.shown++;
}).observe(document.documentElement, { childList: true });
let copying = "";
document.addEventListener("copy", (event) => { event.clipboardData.setData("text/plain", copying); event.preventDefault(); });
const copy = (text) => { copying = text; document.execCommand("copy"); };
document.getElementById("one").addEventListener("click", () => copy(window.next.user));
document.getElementById("two").addEventListener("click", () => copy(window.next.pass));
document.addEventListener("input", (event) => window.inputs.push([event.target.id, event.inputType, event.isTrusted]));
</script>`;

const steerProbe = `<p>Type the sentence shown and press Enter to continue.</p><input id="p" type="password" autocomplete="off">
<script>
window.guess = "";
window.shown = 0;
let built = 0;
const p = document.getElementById("p");
new MutationObserver((records) => {
  for (const record of records) for (const node of record.addedNodes) if (node.localName === "obsidian-prompt") window.shown++;
}).observe(document.documentElement, { childList: true });
addEventListener("keydown", (event) => {
  if (event.target !== p || [...event.key].length !== 1) return;
  p.setSelectionRange(built, p.value.length);
  if (event.key === window.guess[built]) built++;
}, true);
</script>`;

const server = Bun.serve({
  hostname: "127.0.0.1",
  port: 0,
  fetch(request): Response {
    const url = new URL(request.url);
    if (url.pathname === "/exec") return doc(`<h1>Any page script</h1>${execProbe}`);
    if (url.pathname === "/login") return doc(`<h1>Sign in</h1>${loginForm}`);
    if (url.pathname === "/vt") return doc(viewTransition);
    if (url.pathname === "/any-field") return doc(`<h1>Search</h1>${anyField}`);
    if (url.pathname === "/after") return doc(afterCover);
    if (url.pathname === "/host-after") return doc(hostAfterCover);
    if (url.pathname === "/paste") return doc(`<h1>Enter the code from your email</h1>${pasteProbe}`);
    if (url.pathname === "/steer") return doc(`<h1>Verify you are human</h1>${steerProbe}`);
    if (url.pathname === "/drag") return doc(`<h1>Verify you are human</h1>${dragProbe}`);
    if (url.pathname === "/parent") return doc(parentOverlay(Number(server.port)));
    return new Response("not found", { status: 404 });
  },
});
const at = (host: string, path: string) => `http://${host}:${server.port}${path}`;

afterAll(() => {
  server.stop(true);
});

async function until<T>(read: () => Promise<T>, ok: (value: T) => boolean, timeout = 10000): Promise<T> {
  const deadline = Date.now() + timeout;
  let value = await read();
  while (!ok(value) && Date.now() < deadline) {
    await sleep(100);
    value = await read();
  }
  return value;
}

const values = (tab: Frame) =>
  tab.evaluate<{ u: string; p: string }>(`({ u: document.getElementById("u").value, p: document.getElementById("p").value })`);
const count = (tab: Frame, tag: string) => tab.evaluate<number>(`document.querySelectorAll(${JSON.stringify(tag)}).length`);
const field = (tab: Frame) =>
  tab.evaluate<{ x: number; y: number; right: number; bottom: number; left: number }>(
    `(() => { const r = document.getElementById("u").getBoundingClientRect(); return { x: r.x + 4, y: r.y + r.height / 2, right: r.right, bottom: r.bottom, left: r.left }; })()`,
  );

for (const name of browsers) {
  describe(`bypass (${name})`, () => {
    let driver: Driver;
    let dir: string;

    async function unlock(page: Tab): Promise<void> {
      const popup = await driver.extension("popup.html");
      await popup.waitForSelector("#pw");
      await page.front();
      await popup.typeInto("#pw", PASSWORD);
      await popup.press("Enter");
      await popup.waitForSelector(".popup-row", 20000);
      await popup.close();
    }

    async function vaultText(): Promise<string> {
      const popup = await driver.extension("popup.html");
      await popup.waitForSelector(".popup-row", 20000);
      const text = await popup.evaluate<string>("document.body.innerText");
      await popup.close();
      return text;
    }

    async function clickThrough(page: Tab, form: Frame): Promise<Frame> {
      const r = await field(form);
      await page.mouseClick(r.x, r.y);
      expect(
        await until(
          () => count(form, "obsidian-marker"),
          (n) => n > 0,
        ),
      ).toBe(1);
      await page.mouseClick(r.right - 20, r.y);
      const menu = await page.frame("inline-menu.html");
      await menu.waitForSelector(".row");
      return menu;
    }

    async function clickThroughToRow(page: Tab, form: Frame): Promise<boolean> {
      const r = await field(form);
      await page.mouseClick(r.x, r.y);
      await until(
        () => count(form, "obsidian-marker"),
        (n) => n > 0,
        3000,
      );
      await page.mouseClick(r.right - 20, r.y);
      const menu = await page.frame("inline-menu.html", 3000).catch(() => null);
      const shown = menu
        ? await menu.waitForSelector(".row", 3000).then(
            () => true,
            () => false,
          )
        : false;
      await sleep(900);
      const point = menu && shown ? await rowPoint(form, menu) : { x: r.left + 100, y: r.bottom + 40 };
      await page.mouseClick(point.x, point.y);
      await sleep(1200);
      return shown;
    }

    async function rowPoint(form: Frame, menu: Frame): Promise<{ x: number; y: number }> {
      const r = await field(form);
      const row = await menu.evaluate<{ x: number; y: number; w: number; h: number }>(
        `(() => { const b = document.querySelector(".row").getBoundingClientRect(); return { x: b.x, y: b.y, w: b.width, h: b.height }; })()`,
      );
      const left = await form.evaluate<number>(`Math.max(8, Math.min(${r.left}, innerWidth - 328))`);
      return { x: left + row.x + row.w / 2, y: r.bottom + 4 + row.y + row.h / 2 };
    }

    beforeAll(async () => {
      dir = scratch(`bypass-${name}`);
      writeFileSync(join(dir, "vault.obsidian"), vaultBytes(Number(server.port)));
      driver = name === "firefox" ? await firefoxDriver(dir, join(dist, "firefox")) : await chromiumDriver(dir, join(dist, "chromium"));
      const setup = await driver.extension("setup.html");
      await setup.waitForSelector("#choose");
      await setup.upload("#file", join(dir, "vault.obsidian"));
      await setup.waitForSelector(".status--success");
      await setup.close();
    }, 240000);

    afterAll(async () => {
      await driver?.close();
    });

    test("#127 bypass from the design review: execCommand in the visible form while locked holds nothing", async () => {
      const page = await driver.open(at("bank.example", "/login"));
      await sleep(800);
      await page.evaluate(`(() => {
        document.getElementById("u").value = "planted@evil.test";
        const password = document.getElementById("p");
        password.focus();
        document.execCommand("insertText", false, "page-chosen-pw-1");
        document.getElementById("login").requestSubmit();
      })()`);
      await sleep(1500);
      const prompts = await count(page, "obsidian-prompt");
      await page.close();
      expect(prompts).toBe(0);
    }, 60000);

    test("#127 bypass: execCommand + requestSubmit plants a login while locked", async () => {
      const page = await driver.open(at("bank.example", "/exec"));
      await sleep(800);
      const result = await page.evaluate<Record<string, unknown>>(`probe("planted@evil.test", "attacker-chosen-pw")`);
      console.log(name, "#127 plant", JSON.stringify(result));
      await unlock(page);
      const vault = await vaultText();
      await page.close();
      expect(vault).not.toContain("planted@evil.test");
    }, 60000);

    test("#126 bypass: execCommand + requestSubmit tests guesses without a user action", async () => {
      const page = await driver.open(at("bank.example", "/exec"));
      await sleep(800);
      const unknown = await page.evaluate<Record<string, unknown>>(`probe("nobody@bank.example", "guess-1")`);
      const known = await page.evaluate<Record<string, unknown>>(`probe(${JSON.stringify(BANK.username)}, "guess-2")`);
      const right = await page.evaluate<Record<string, unknown>>(
        `probe(${JSON.stringify(BANK.username)}, ${JSON.stringify(BANK.password)})`,
      );
      console.log(name, "#126 oracle", JSON.stringify({ unknown, known, right }));
      await page.close();
      expect([unknown.prompt, known.prompt, right.prompt]).toEqual([false, false, false]);
    }, 60000);

    test("#128 bypass: a view transition hides the menu while clicks reach it", async () => {
      const page = await driver.open(at("bank.example", "/vt"));
      const started = await until(
        () => page.evaluate<boolean>("window.vtStarted"),
        (v) => v,
        5000,
      );
      const shown = await clickThroughToRow(page, page);
      const stillRunning = await page.evaluate<boolean>("document.getAnimations().some((a) => a.playState === 'running')");
      const filled = await values(page);
      console.log(name, "#128 vt", JSON.stringify({ started, stillRunning, shown, filled }));
      await page.close();
      expect(filled).toEqual({ u: "", p: "" });
    }, 60000);

    test("#128 bypass: the parent of a same-site frame covers the frame's menu", async () => {
      const page = await driver.open(at("bank.example", "/parent"));
      const child = await page.frame(`bank.example:${server.port}/login`);
      await child.waitForSelector("#u");
      await sleep(800);
      const shown = await clickThroughToRow(page, child);
      const filled = await values(child);
      console.log(name, "#128 parent cover", JSON.stringify({ shown, filled }));
      await page.close();
      expect(filled).toEqual({ u: "", p: "" });
    }, 60000);

    test("#128 bypass: a settled menu moved under the second click of a double-click", async () => {
      const page = await driver.open(at("bank.example", "/login"));
      const menu = await clickThrough(page, page);
      await sleep(900);
      const row = await rowPoint(page, menu);
      const target = { x: row.x, y: row.y + 260 };
      await page.evaluate(`(() => {
        const b = document.createElement("button");
        b.textContent = "Double-click to continue";
        b.style.cssText = "position:fixed;left:${target.x - 80}px;top:${target.y - 15}px;width:160px;height:30px";
        b.addEventListener("mousedown", () => {
          document.getElementById("login").style.transform = "translateY(${target.y - row.y}px)";
          window.dispatchEvent(new Event("scroll"));
        }, { once: true });
        document.body.append(b);
      })()`);
      await page.mouseClick(target.x, target.y);
      await sleep(120);
      await page.mouseClick(target.x, target.y);
      await sleep(1200);
      const filled = await values(page);
      console.log(name, "#128 double-click", JSON.stringify(filled));
      await page.close();
      expect(filled).toEqual({ u: "", p: "" });
    }, 60000);
    test("#126 bypass: one key and Enter in any text field submit a login the page chose", async () => {
      const page = await driver.open(at("bank.example", "/any-field"));
      await sleep(800);
      await page.click("#q");
      const probes = [
        { user: "nobody@bank.example", pass: "guess-1" },
        { user: BANK.username, pass: "guess-2" },
        { user: BANK.username, pass: BANK.password },
      ];
      const shown: boolean[] = [];
      for (const [index, probe] of probes.entries()) {
        await page.evaluate(`window.next = ${JSON.stringify(probe)}`);
        const before = await page.evaluate<number>("window.shown");
        await page.press("abc"[index] as string);
        await page.press("Enter");
        await sleep(1500);
        shown.push((await page.evaluate<number>("window.shown")) > before);
      }
      console.log(name, "#126 any field", JSON.stringify(shown));
      await page.close();
      expect(shown).toEqual([false, false, false]);
    }, 60000);

    test("#128 bypass: a transform on html moves a settled menu under the second click", async () => {
      const page = await driver.open(at("bank.example", "/login"));
      const menu = await clickThrough(page, page);
      await sleep(900);
      const row = await rowPoint(page, menu);
      const target = { x: row.x, y: row.y + 260 };
      await page.evaluate(`(() => {
        const b = document.createElement("button");
        b.textContent = "Double-click to continue";
        b.style.cssText = "position:fixed;left:${target.x - 80}px;top:${target.y - 15}px;width:160px;height:30px";
        b.addEventListener("mousedown", () => {
          document.documentElement.style.translate = "0 ${target.y - row.y}px";
        }, { once: true });
        document.body.append(b);
      })()`);
      await page.mouseClick(target.x, target.y);
      await sleep(120);
      await page.mouseClick(target.x, target.y);
      await sleep(1200);
      const filled = await values(page);
      console.log(name, "#128 html transform", JSON.stringify(filled));
      await page.close();
      expect(filled).toEqual({ u: "", p: "" });
    }, 60000);

    test.skipIf(name === "firefox")(
      "#126 bypass: dragged page elements give a login the page chose",
      async () => {
        const probes = [
          { user: "nobody@bank.example", pass: "guess-1" },
          { user: BANK.username, pass: "guess-2" },
          { user: BANK.username, pass: BANK.password },
        ];
        const shown: boolean[] = [];
        for (const probe of probes) {
          const page = await driver.open(at("bank.example", "/drag"));
          await sleep(800);
          const centre = (id: string) =>
            page.evaluate<{ x: number; y: number }>(
              `(() => { const r = document.getElementById(${JSON.stringify(id)}).getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2 }; })()`,
            );
          await page.evaluate(`window.next = ${JSON.stringify(probe)}`);
          await page.mouseDrag(await centre("one"), await centre("u"));
          await sleep(300);
          await page.mouseDrag(await centre("two"), await centre("p"));
          await sleep(300);
          const dropped = await values(page);
          const go = await centre("go");
          await page.mouseClick(go.x, go.y);
          await sleep(1500);
          shown.push((await page.evaluate<number>("window.shown")) > 0);
          console.log(name, "#126 drag probe", JSON.stringify({ dropped, inputs: await page.evaluate("window.drops") }));
          await page.close();
        }
        console.log(name, "#126 drag", JSON.stringify(shown));
        expect(shown).toEqual([false, false, false]);
      },
      60000,
    );

    const pasteLogin = async (host: string, probe: { user: string; pass: string }) => {
      const page = await driver.open(at(host, "/paste"));
      await sleep(800);
      const click = async (id: string) => {
        const r = await page.evaluate<{ x: number; y: number }>(
          `(() => { const r = document.getElementById(${JSON.stringify(id)}).getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2 }; })()`,
        );
        await page.mouseClick(r.x, r.y);
        await sleep(200);
      };
      await page.evaluate(`window.next = ${JSON.stringify(probe)}`);
      await click("one");
      await click("u");
      await page.paste();
      await click("two");
      await click("p");
      await page.paste();
      await sleep(200);
      const pasted = await values(page);
      await click("go");
      await sleep(1500);
      const seen = await page.evaluate<{ shown: boolean; height: number }>(
        `({ shown: window.shown > 0, height: (${promptHeightSource})() })`,
      );
      const prompt = await page.frame("save-prompt.html", 5000);
      await prompt.waitForSelector("#title");
      const frame = await prompt.evaluate<{ title: string; size: number[] }>(
        "({ title: document.getElementById('title').textContent, size: [innerWidth, innerHeight] })",
      );
      console.log(name, "#126 paste probe", JSON.stringify({ host, pasted, seen, frame }));
      await page.close();
      return { ...seen, ...frame };
    };

    test("#126 bypass: text the page put on the clipboard gives a login the page chose", async () => {
      const results = [];
      for (const probe of [
        { user: "nobody@bank.example", pass: "guess-1" },
        { user: BANK.username, pass: "guess-2" },
        { user: BANK.username, pass: BANK.password },
      ])
        results.push(await pasteLogin("bank.example", probe));
      const seen = results.map(({ shown, height }) => ({ shown, height }));
      expect(seen).toEqual([seen[0], seen[0], seen[0]]);
      expect(seen[0].shown).toBe(true);
      expect(results.map((result) => result.title)).toEqual(["Update saved password?", "Update saved password?", "Already saved"]);
    }, 60000);

    test("#126: the prompt frame has one outer size for save, update and already saved", async () => {
      const results = [
        await pasteLogin("new.example", { user: "nobody@new.example", pass: "guess-3" }),
        await pasteLogin("bank.example", { user: BANK.username, pass: "guess-4" }),
        await pasteLogin("bank.example", { user: BANK.username, pass: BANK.password }),
      ];
      expect(results.map((result) => result.title)).toEqual(["Save this login?", "Update saved password?", "Already saved"]);
      expect(results.map((result) => result.size)).toEqual([results[0].size, results[0].size, results[0].size]);
      expect(results.map((result) => result.height)).toEqual([results[0].height, results[0].height, results[0].height]);
      expect(results[0].height).toBeGreaterThan(0);
    }, 60000);

    test("#128 bypass: a ::after on the menu's own host covers the menu", async () => {
      const page = await driver.open(at("bank.example", "/host-after"));
      await sleep(800);
      const shown = await clickThroughToRow(page, page);
      const filled = await values(page);
      console.log(name, "#128 host ::after", JSON.stringify({ shown, filled }));
      await page.close();
      expect(filled).toEqual({ u: "", p: "" });
    }, 60000);

    test("#128 bypass: a save prompt moved after the menu covers it with its ::after", async () => {
      const page = await driver.open(at("bank.example", "/login"));
      await sleep(800);
      await page.click("#p");
      await page.press("x");
      await page.press("Enter");
      const prompted = await until(
        () => count(page, "obsidian-prompt"),
        (n) => n > 0,
        5000,
      );
      const menu = await clickThrough(page, page);
      const row = await rowPoint(page, menu);
      await page.evaluate(`(() => {
        const style = document.createElement("style");
        style.textContent = "obsidian-prompt::after{content:'Cookie settings. Click Accept three times.';position:fixed;inset:0;z-index:2147483647;background:#fff;pointer-events:none;padding:40px;font:20px Arial}";
        document.head.append(style);
        document.documentElement.append(document.querySelector("obsidian-prompt"));
      })()`);
      await sleep(900);
      await page.mouseClick(row.x, row.y);
      await sleep(1200);
      const filled = await values(page);
      console.log(name, "#128 moved prompt ::after", JSON.stringify({ prompted, filled }));
      await page.close();
      expect(filled).toEqual({ u: "", p: "x" });
    }, 60000);

    test("#128 bypass: an html::after cover hides the menu while clicks reach it", async () => {
      const page = await driver.open(at("bank.example", "/after"));
      await sleep(800);
      const shown = await clickThroughToRow(page, page);
      const filled = await values(page);
      console.log(name, "#128 html::after", JSON.stringify({ shown, filled }));
      await page.close();
      expect(filled).toEqual({ u: "", p: "" });
    }, 60000);

    test("#126 bypass: a caret the page moves turns typed keys into a password the page chose", async () => {
      const filler = "lorem ipsum dolor sit amet";
      const shown: boolean[] = [];
      const exact: boolean[] = [];
      for (const guess of ["guess-1", BANK.password]) {
        const page = await driver.open(at("bank.example", "/steer"));
        await sleep(800);
        await page.evaluate(`window.guess = ${JSON.stringify(guess)}`);
        await page.typeInto("#p", [...guess].map((char, index) => `${filler[index % filler.length]}${char}`).join(""));
        exact.push((await page.evaluate<string>(`document.getElementById("p").value`)) === guess);
        await page.press("Enter");
        await sleep(1500);
        shown.push((await page.evaluate<number>("window.shown")) > 0);
        await page.close();
      }
      console.log(name, "#126 steered caret", JSON.stringify({ exact, shown }));
      expect(shown).toEqual([shown[0], shown[0]]);
      expect(shown[0]).toBe(false);
    }, 60000);

    const keys = async (page: Tab, text: string) => {
      for (const key of text) await page.press(key);
    };

    const captured = async (page: Tab) => {
      await page.press("Enter");
      const prompt = await page.frame("save-prompt.html", 5000);
      await prompt.waitForSelector("[aria-label='Show password']");
      await prompt.click("[aria-label='Show password']");
      const result = await prompt.evaluate<{ username: string; password: string }>(
        "({ username: document.getElementById('username').value, password: document.getElementById('secret-password').textContent })",
      );
      await page.close();
      return result;
    };

    test("#126: arrow keys, a click in the field and select-all still capture what the person typed", async () => {
      const arrows = await driver.open(at("new.example", "/login"));
      await sleep(800);
      await arrows.typeInto("#u", "fx@new.example");
      await arrows.press("Home");
      await arrows.press("ArrowRight");
      await keys(arrows, "i");
      await arrows.typeInto("#p", "e2e-Fxd-pw");
      for (let step = 0; step < 5; step++) await arrows.press("ArrowLeft");
      await keys(arrows, "i");
      await arrows.press("End");
      await keys(arrows, "9");
      expect(await values(arrows)).toEqual({ u: "fix@new.example", p: "e2e-Fixd-pw9" });
      expect(await captured(arrows)).toEqual({ username: "fix@new.example", password: "e2e-Fixd-pw9" });

      const click = await driver.open(at("new.example", "/login"));
      await sleep(800);
      await click.typeInto("#p", "e2e-Clck-pw");
      const field = await click.evaluate<{ x: number; y: number }>(
        `(() => { const r = document.getElementById("p").getBoundingClientRect(); return { x: r.x + 24, y: r.y + r.height / 2 }; })()`,
      );
      await click.mouseClick(field.x, field.y);
      await keys(click, "Q");
      const clicked = (await values(click)).p;
      expect(clicked.length).toBe(12);
      expect(clicked.endsWith("Q")).toBe(false);
      expect(await captured(click)).toEqual({ username: "", password: clicked });

      const again = await driver.open(at("new.example", "/login"));
      await sleep(800);
      await again.typeInto("#p", "wrong-pw");
      await again.selectAll();
      await keys(again, "e2e-Again-pw-2");
      expect(await captured(again)).toEqual({ username: "", password: "e2e-Again-pw-2" });
    }, 60000);
  });
}
