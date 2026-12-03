import { rmSync } from "node:fs";
import { launchChromium, scratch } from "../browsers.ts";
const dir = scratch("crboth");
const c = await launchChromium(dir);
try {
  const p = await c.newPage();
  await p.goto("http://localhost:47801/frames.html");
  await p.waitForTimeout(800);
  const both = p.frames().find((f) => f.url().includes("f=both"))!;
  const same = p.frames().find((f) => f.url().includes("f=same"))!;
  console.log("both immediate", await both.evaluate("[navigator.userActivation.isActive, 0]"), await both.evaluate("probe().then(p => [p.createRpid, p.getRpid])"));
  console.log("both 6s", await both.evaluate("new Promise(r => setTimeout(r, 6000)).then(async () => [navigator.userActivation.isActive, (await probe()).createRpid, (await probe()).getRpid])"));
  console.log("same 6s", await same.evaluate("new Promise(r => setTimeout(r, 6000)).then(async () => [navigator.userActivation.isActive, (await probe()).createRpid])"));
  const p2 = await c.newPage();
  await p2.goto("about:blank");
  console.log("background tab top", await p.evaluate("probe().then(x => [document.hasFocus(), document.visibilityState, x.createRpid, x.getRpid])"));
} finally { await c.close(); rmSync(dir, { recursive: true, force: true }); }
