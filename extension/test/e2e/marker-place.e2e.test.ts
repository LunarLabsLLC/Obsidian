import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { chromiumDriver, type Driver, type Frame, firefoxDriver, scratch, type Tab } from "./browsers.ts";
import { PASSWORD, vaultBytes } from "./fixture.ts";

const browsers = (process.env.BROWSERS ?? "chromium,firefox").split(",") as ("chromium" | "firefox")[];
const dist = join(import.meta.dir, "../../dist");
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
const NOTE = "Obsidian is not showing its menu because this page could hide or alter it.";
const MARKER = 28;
const INSET = 6;

const doc = (body: string) =>
  new Response(
    `<!doctype html><html><head><meta charset="utf-8"><style>body{font:15px Arial;margin:40px}input{display:block;width:280px;height:32px;margin:0 0 12px}dialog{border:1px solid #888;padding:24px}#card{width:328px;padding:24px;border:1px solid #888}</style></head><body>${body}</body></html>`,
    { headers: { "content-type": "text/html; charset=utf-8" } },
  );

const loginForm = `<form id="login" action="/nowhere"><input id="u" type="email"><input id="p" type="password"><button id="go" type="submit">Sign in</button></form>
<script>document.getElementById("login").addEventListener("submit", (event) => event.preventDefault());</script>`;
const cookieNotice = `<div id="cookies" popover="manual" style="inset:auto 16px 16px auto;width:220px;margin:0;padding:12px;border:1px solid #888">We use cookies.</div>
<script>document.getElementById("cookies").showPopover();</script>`;
const card = (transform: string) =>
  doc(`<h1>Sign in</h1><div id="card" style="transform:${transform}">${loginForm}</div><div style="height:2400px"></div>${cookieNotice}`);

const server = Bun.serve({
  hostname: "127.0.0.1",
  port: 0,
  fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === "/card") return card("translateY(60px)");
    if (url.pathname === "/scaled") return card("translate(30px, 20px) scale(0.9)");
    if (url.pathname === "/dialog")
      return doc(
        `<h1>Sign in to the bank</h1><dialog id="sheet" style="transform:translateY(-40px)"><h2>Sign in</h2>${loginForm}</dialog>
<script>document.getElementById("sheet").showModal();</script>`,
      );
    return new Response("not found", { status: 404 });
  },
});
const at = (path: string) => `http://bank.example:${server.port}${path}`;

afterAll(() => {
  server.stop(true);
});

async function until<T>(read: () => Promise<T>, ok: (value: T) => boolean, timeout = 10000): Promise<T> {
  const deadline = Date.now() + timeout;
  let value = await read();
  while (!ok(value) && Date.now() < deadline) {
    await sleep(50);
    value = await read();
  }
  return value;
}

interface Box {
  left: number;
  top: number;
  right: number;
  bottom: number;
}

const count = (tab: Frame, tag: string) => tab.evaluate<number>(`document.querySelectorAll(${JSON.stringify(tag)}).length`);
const field = (tab: Frame) =>
  tab.evaluate<Box>(
    `(() => { const r = document.getElementById("u").getBoundingClientRect(); return { left: r.left, top: r.top, right: r.right, bottom: r.bottom }; })()`,
  );
const hits = (tab: Frame, points: [number, number][]) =>
  tab.evaluate<string[]>(`${JSON.stringify(points)}.map(([x, y]) => document.elementFromPoint(x, y)?.localName ?? "")`);

function wanted(box: Box, scale: number): Box {
  const size = MARKER * scale;
  const left = box.right - (MARKER + INSET) * scale;
  const top = box.top + (box.bottom - box.top - size) / 2;
  return { left, top, right: left + size, bottom: top + size };
}

for (const name of browsers) {
  describe(`marker under a transformed ancestor (${name})`, () => {
    let driver: Driver;

    async function showMarker(tab: Tab): Promise<void> {
      await tab.waitForSelector("#u");
      const spot = await field(tab);
      await tab.mouseClick(spot.left + 4, (spot.top + spot.bottom) / 2);
      expect(
        await until(
          () => count(tab, "obsidian-marker"),
          (markers) => markers > 0,
        ),
      ).toBe(1);
    }

    async function expectMarkerInField(tab: Tab, scale: number): Promise<Box> {
      const spot = await field(tab);
      const box = wanted(spot, scale);
      const middle = (box.top + box.bottom) / 2;
      const inside: [number, number][] = [
        [box.left + 2, box.top + 2],
        [box.right - 2, box.top + 2],
        [box.left + 2, box.bottom - 2],
        [box.right - 2, box.bottom - 2],
        [(box.left + box.right) / 2, middle],
      ];
      expect(
        await until(
          () => hits(tab, inside),
          (found) => found.every((tag) => tag === "obsidian-marker"),
          2000,
        ),
      ).toEqual(inside.map(() => "obsidian-marker"));
      expect(
        await hits(tab, [
          [box.left - 3, middle],
          [box.right + 3, middle],
        ]),
      ).toEqual(["input", "input"]);
      if (name === "chromium") {
        const drawn = await tab.shadowRect("obsidian-marker", "button");
        expect(drawn?.left).toBeCloseTo(box.left, 1);
        expect(drawn?.top).toBeCloseTo(box.top, 1);
        expect(drawn?.right).toBeCloseTo(box.right, 1);
        expect(drawn?.bottom).toBeCloseTo(box.bottom, 1);
      }
      return box;
    }

    async function expectNoteUnderField(tab: Tab): Promise<void> {
      if (name !== "chromium") return;
      const spot = await field(tab);
      const shown = await until(
        () => tab.shadowRect("obsidian-marker", "p"),
        (note) => note !== null && Math.abs(note.top - (spot.bottom + 4)) < 0.1,
        2000,
      );
      expect(shown?.text).toContain(NOTE);
      expect(shown?.top).toBeCloseTo(spot.bottom + 4, 1);
      expect(shown?.left).toBeCloseTo(spot.left, 1);
    }

    beforeAll(async () => {
      const dir = scratch(`marker-place-${name}`);
      writeFileSync(join(dir, "vault.obsidian"), vaultBytes(Number(server.port)));
      driver = name === "firefox" ? await firefoxDriver(dir, join(dist, "firefox")) : await chromiumDriver(dir, join(dist, "chromium"));
      const setup = await driver.extension("setup.html");
      await setup.waitForSelector("#choose");
      await setup.upload("#file", join(dir, "vault.obsidian"));
      await setup.waitForSelector(".status--success");
      await setup.close();
      const popup = await driver.extension("popup.html");
      await popup.waitForSelector("#pw");
      await popup.typeInto("#pw", PASSWORD);
      await popup.press("Enter");
      await popup.waitForSelector(".popup-row", 20000);
      await popup.close();
    }, 240000);

    afterAll(async () => {
      await driver?.close();
    });

    for (const [how, path, scale] of [
      ["moved", "/card", 1],
      ["moved and scaled", "/scaled", 0.9],
    ] as [string, string, number][]) {
      test(`#368: in a ${how} container the marker is drawn inside its field and the note under it, also after a scroll, a slide and growing to full size`, async () => {
        const tab = await driver.open(at(path));
        await showMarker(tab);
        const box = await expectMarkerInField(tab, scale);
        await tab.mouseClick((box.left + box.right) / 2, (box.top + box.bottom) / 2);
        await sleep(600);
        expect(await count(tab, "obsidian-menu")).toBe(0);
        await expectNoteUnderField(tab);
        await tab.evaluate("scrollBy(0, 40)");
        await expectMarkerInField(tab, scale);
        await expectNoteUnderField(tab);
        const before = await field(tab);
        await tab.evaluate(`document.getElementById("card").style.translate = "24px 16px"`);
        const after = await field(tab);
        expect(after.left).toBeCloseTo(before.left + 24, 1);
        await expectMarkerInField(tab, scale);
        await tab.evaluate(`document.getElementById("card").style.transform = "translate(30px, 20px)"`);
        await expectMarkerInField(tab, 1);
        await tab.close();
      }, 60000);
    }

    test("#368: in a moved modal dialog the marker is drawn inside its field and the note under it", async () => {
      const tab = await driver.open(at("/dialog"));
      await showMarker(tab);
      const box = await expectMarkerInField(tab, 1);
      expect(
        await tab.evaluate<boolean>(
          `(() => { const d = document.getElementById("sheet"); return d.scrollHeight > d.clientHeight || d.scrollWidth > d.clientWidth; })()`,
        ),
      ).toBe(false);
      await tab.mouseClick((box.left + box.right) / 2, (box.top + box.bottom) / 2);
      await sleep(600);
      expect(await count(tab, "obsidian-menu")).toBe(0);
      await expectNoteUnderField(tab);
      await tab.close();
    }, 60000);
  });
}
