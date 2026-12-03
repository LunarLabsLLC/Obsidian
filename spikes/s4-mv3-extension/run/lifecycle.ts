import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { scratch, targetDir } from "./browsers.ts";
import { chromiumDriver, type Driver, firefoxDriver, installHosts, retries, type Tab } from "./driver.ts";

const which = process.argv[2];
const idleMs = Number(process.env.IDLE_MS ?? (which === "firefox" ? 3000 : 30000));
const dir = scratch(`lifecycle-${which}`);
const variant = process.env.VARIANT ?? "";
const ext = `${targetDir}/ext/${which}${variant}`;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const prefs = { "extensions.background.idle.timeout": idleMs, "extensions.webextensions.keepStorageOnUninstall": true, "extensions.webextensions.keepUuidOnUninstall": true };
const launch = () => (which === "chromium" ? chromiumDriver(dir, ext) : firefoxDriver(dir, ext, prefs));
const R: Record<string, any> = { idleTimeoutMs: idleMs };
const brief = (s: any) => ({ instanceId: s.instanceId.slice(0, 8), boots: s.boots, memoryUnlocked: s.memoryUnlocked, sessionUnlocked: s.sessionUnlocked, pending: s.pending, nativeHeld: s.nativeHeld });

async function settle(tab: Tab, name: string, ms = 70000) {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline) {
    const state = await tab.eval(`jobs[${JSON.stringify(name)}]`);
    if (state?.state === "settled") return state.value;
    await sleep(250);
  }
  return { stillPending: true };
}

async function startAndWait(d: Driver, tab: Tab, name: string, user: string) {
  await tab.focus();
  await tab.eval(`window.armed = ${JSON.stringify([name, "register", user])}`);
  await tab.click(undefined, "#go");
  return d.approval(6000);
}

let d = await launch();
try {
  R.browser = d.name;
  R.variant = variant || "default";
  R.version = d.version;
  installHosts(d, dir);
  R.s0 = brief(await d.debug({ type: "status" }));
  await d.debug({ type: "unlock", mode: "memory" });
  await d.debug({ type: "unlock", mode: "session" });
  R.s1_unlocked = brief(await d.debug({ type: "status" }));

  if (d.stopBackground) {
    await d.stopBackground();
    await sleep(500);
    R.s2_afterForcedStop = brief(await d.debug({ type: "status" }));
  }

  const rp = await d.open("http://localhost:47801/rp.html");
  await sleep(idleMs * 2 + 3000);
  const wake = await startAndWait(d, rp, "wake", "wake-user");
  await wake?.decide(true);
  R.s3_afterIdleWokenByContentScript = { approvalShown: Boolean(wake), register: (await settle(rp, "wake"))?.result?.verified ?? "failed", status: brief(await d.debug({ type: "status" })) };

  const slow = await startAndWait(d, rp, "slow", "slow-user");
  const before = brief(await d.debug({ type: "status" }));
  await sleep(idleMs * 3 + 3000);
  const during = brief(await d.debug({ type: "status" }));
  await slow?.decide(true);
  R.s4_pendingAcrossIdle = { waitedMs: idleMs * 3 + 3000, before, during, page: await settle(rp, "slow"), after: brief(await d.debug({ type: "status" })) };

  if (d.stopBackground) {
    const stopped = await startAndWait(d, rp, "stopped", "stopped-user");
    await d.stopBackground();
    await sleep(500);
    await stopped?.decide(true);
    R.s5_pendingAcrossForcedStop = { page: await settle(rp, "stopped", 15000), after: brief(await d.debug({ type: "status" })) };
  }

  const held = await d.debug({ type: "native", hold: true });
  const heldStart = brief(await d.debug({ type: "status" }));
  await sleep(idleMs * 3 + 3000);
  R.s6_nativePortHeldAcrossIdle = { ping: held.ok, hostPid: held.reply?.pid, before: heldStart, after: brief(await d.debug({ type: "status" })) };
  await d.debug({ type: "native-release" });
  await sleep(1000);
  const hostLog = existsSync(`${dir}/host.log`) ? readFileSync(`${dir}/host.log`, "utf8").trim().split("\n").map((l) => JSON.parse(l)) : [];
  R.s6_nativePortHeldAcrossIdle.hostEvents = hostLog.map((e) => `${e.event}:${e.pid}`);

  await d.close();
  d = await launch();
  R.s7_afterBrowserRestart = brief(await d.debug({ type: "status" }));
} finally {
  await d.close();
  R.debugMessageRetries = retries;
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(`${targetDir}/results`, { recursive: true });
  writeFileSync(`${targetDir}/results/lifecycle-${which}${variant}.json`, JSON.stringify(R, null, 1));
  console.log(JSON.stringify(R, null, 1));
}
