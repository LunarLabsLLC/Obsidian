import { rmSync } from "node:fs";
import { scratch, targetDir } from "../browsers.ts";
import { firefoxDriver } from "../driver.ts";
const dir = scratch("ffwake");
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const d = await firefoxDriver(dir, `${targetDir}/ext/firefox`, { "extensions.background.idle.timeout": 3000 });
const t0 = Date.now();
const tryStatus = async () => { try { const s = await d.debug({ type: "status" }); return `ok ${s.instanceId.slice(0, 8)} boots=${s.boots}`; } catch (e: any) { return `ERR ${e.message.slice(0, 80)}`; } };
try {
  for (let i = 0; i < 6; i++) { console.log(Date.now() - t0, await tryStatus()); await sleep(1000); }
  await sleep(8000);
  console.log("after 8s idle", Date.now() - t0, await tryStatus(), await tryStatus());
  const t = await d.open("http://localhost:47801/rp.html");
  await t.focus();
  console.log("content-script request after idle", JSON.stringify(await t.eval(`rp.raw("get", { challenge: new Uint8Array(32), rpId: "nothing.localhost" })`)));
  console.log("status after content-script wake", await tryStatus());
} finally { await d.close(); rmSync(dir, { recursive: true, force: true }); }
