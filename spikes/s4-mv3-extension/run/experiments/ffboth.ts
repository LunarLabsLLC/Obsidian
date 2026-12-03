import { rmSync } from "node:fs";
import { scratch, targetDir } from "../browsers.ts";
import { firefoxDriver } from "../driver.ts";
const dir = scratch("ffboth");
const d = await firefoxDriver(dir, `${targetDir}/ext/firefox`);
const create = `rp.raw("create", { challenge: new Uint8Array(32), rp: { name: "x", id: "nothing.localhost" }, user: { id: new Uint8Array([1]), name: "a", displayName: "a" }, pubKeyCredParams: [{ type: "public-key", alg: -7 }] })`;
try {
  await d.debug({ type: "unlock", mode: "session" });
  const f = await d.open("http://localhost:47801/frames.html");
  await new Promise((r) => setTimeout(r, 800));
  await f.focus();
  console.log("native probe both frame (no ext shim in probe.js? shimmed):", JSON.stringify(await f.frameEval("f=both", "probe()")));
  console.log("both create immediately", JSON.stringify(await f.frameEval("f=both", "navigator.userActivation.isActive")), JSON.stringify(await f.frameEval("f=both", "probe().then(p => p.createRpid)")));
  console.log("both create after 6s", JSON.stringify(await f.frameEval("f=both", "new Promise(r => setTimeout(r, 6000)).then(() => [navigator.userActivation.isActive, navigator.userActivation.hasBeenActive]).then(async (a) => [a, (await probe()).createRpid, (await probe()).getRpid])")));
  console.log("same create after 6s", JSON.stringify(await f.frameEval("f=same", "new Promise(r => setTimeout(r, 6000)).then(async () => [navigator.userActivation.isActive, (await probe()).createRpid])")));
  console.log("same", JSON.stringify(await f.frameEval("f=same", "probe()")));
  console.log("top", JSON.stringify(await f.eval("probe()")));
  console.log(JSON.stringify((await d.debug({ type: "status" })).refusals.map((r: any) => [r.kind, r.url])));
} finally { await d.close(); rmSync(dir, { recursive: true, force: true }); }
