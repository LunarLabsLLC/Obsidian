import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { join } from "node:path";
import vectors from "../../../spec/vectors/vault/share-link.json";
import { chromiumDriver, type Driver, firefoxDriver, scratch, type Tab, until } from "./browsers.ts";

const browsers = (process.env.BROWSERS ?? "chromium,firefox").split(",") as ("chromium" | "firefox")[];
const viewer = join(import.meta.dir, "../../../target/share-viewer");
const FONT = "/share-viewer/jetbrains-mono-latin-wght-normal.woff2";
const { pathname, hash } = new URL(vectors.url);
const link = `/v1/links/${vectors.id_hex}`;
const status = "a46176016576696577730067657870697265731af48657006870617373636f6465f4";
let sealed: Buffer;
let requested: string[] = [];
let fontMissing = false;

const cbor = (bytes: Buffer) => new Response(new Uint8Array(bytes), { headers: { "content-type": "application/cbor" } });
const server = Bun.serve({
  hostname: "127.0.0.1",
  port: 0,
  async fetch(request) {
    const path = new URL(request.url).pathname;
    requested.push(path);
    if (path === link) return cbor(Buffer.from(status, "hex"));
    if (path === `${link}/views`) {
      const head = Buffer.from("a2617601667365616c6564590000", "hex");
      head.writeUInt16BE(sealed.length, head.length - 2);
      return cbor(Buffer.concat([head, sealed]));
    }
    const file = Bun.file(join(viewer, path === pathname ? "index.html" : path));
    return (await file.exists()) && !(fontMissing && path === FONT) ? new Response(file) : new Response(null, { status: 404 });
  },
});

afterAll(() => {
  server.stop(true);
});

const shown = (tab: Tab, label: string) =>
  tab.evaluate<{ text: string; family: string; ligatures: string }>(
    `(() => {
      const row = [...document.querySelectorAll(".field")].find((el) => el.querySelector("dt").textContent === ${JSON.stringify(label)});
      const value = row.querySelector(".value");
      const style = getComputedStyle(value);
      return { text: value.textContent, family: style.fontFamily.split(",")[0].replaceAll('"', ""), ligatures: style.fontVariantLigatures };
    })()`,
  );
const settledFont = (tab: Tab) =>
  until(
    () => tab.evaluate<string>(`[...document.fonts].find((font) => font.family.includes("JetBrains Mono")).status`),
    (status) => status !== "loading",
  );

for (const name of browsers) {
  describe(name, () => {
    let driver: Driver;

    async function openShared(title: string): Promise<Tab> {
      sealed = Buffer.from(vectors.cases.find((entry) => entry.name === title)?.sealed_hex ?? "", "hex");
      requested = [];
      const tab = await driver.open(`http://127.0.0.1:${server.port}${pathname}${hash}`);
      await tab.waitForSelector("form .key");
      expect(requested).not.toContain(FONT);
      await tab.evaluate("window.unhandled = []; addEventListener('unhandledrejection', (event) => unhandled.push(String(event.reason)))");
      await tab.click("form .key");
      await tab.waitForSelector(".value");
      return tab;
    }

    beforeAll(async () => {
      const dir = scratch(`${name}-share-viewer`);
      const dist = join(import.meta.dir, "../../dist", name);
      driver = await (name === "chromium" ? chromiumDriver : firefoxDriver)(dir, dist);
    }, 120000);

    afterAll(() => driver?.close());

    for (const missing of [false, true]) {
      test(`showing and hiding a password requests nothing ${missing ? "after the secret font failed" : "and uses the secret font"}`, async () => {
        fontMissing = missing;
        const tab = await openShared("login with one file");
        const dots = { text: "••••••••", family: "Inter", ligatures: "normal" };
        expect(await settledFont(tab)).toBe(missing ? "error" : "loaded");
        expect(requested.filter((path) => path === FONT)).toHaveLength(1);
        expect(await shown(tab, "password")).toEqual(dots);
        expect((await shown(tab, "username")).family).toBe("Inter");
        const before = requested.length;
        for (let press = 0; press < 2; press++) {
          await tab.click("[aria-label='Show password']");
          expect(await shown(tab, "password")).toEqual({
            text: "correct horse battery staple",
            family: "JetBrains Mono",
            ligatures: "no-contextual",
          });
          await Bun.sleep(300);
          await tab.click("[aria-label='Hide password']");
          expect(await shown(tab, "password")).toEqual(dots);
        }
        await Bun.sleep(300);
        expect(requested.slice(before)).toEqual([]);
        expect(await tab.evaluate<string[]>("unhandled")).toEqual([]);
        await tab.close();
      });
    }

    test("the share page shows a shared text in the secret font", async () => {
      fontMissing = false;
      const tab = await openShared("text with a title");
      expect(await shown(tab, "Text")).toEqual({
        text: "door code 4711\nback gate",
        family: "JetBrains Mono",
        ligatures: "no-contextual",
      });
      expect(await settledFont(tab)).toBe("loaded");
      await tab.close();
    });
  });
}

test("the built share page ships the licence of the secret font", async () => {
  expect(await Bun.file(join(viewer, "share-viewer/JetBrainsMono-OFL.txt")).text()).toContain("SIL OPEN FONT LICENSE");
});

test("the built share page ships every file it names", async () => {
  const page = await Bun.file(join(viewer, "index.html")).text();
  for (const [path] of page.matchAll(/\/share-viewer\/[\w.-]+/g)) expect(await Bun.file(join(viewer, path)).exists(), path).toBe(true);
});
