import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { scratch, targetDir } from "./browsers.ts";
import { chromiumDriver, type Driver, firefoxDriver, installHosts, type Tab } from "./driver.ts";

const which = process.argv[2];
const dir = scratch(`scenario-${which}`);
const base = "http://localhost:47801";
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const R: Record<string, any> = {};

async function job(tab: Tab, name: string, method: string, ...args: unknown[]) {
  await tab.eval(`window.armed = ${JSON.stringify([name, method, ...args])}`);
  await tab.click(undefined, "#go");
}

async function jobIn(tab: Tab, frame: string, name: string, method: string, ...args: unknown[]) {
  await tab.frameEval(frame, `window.armed = ${JSON.stringify([name, method, ...args])}`);
  await tab.click(frame, "#go");
}

async function settle(read: () => Promise<any>, ms = 15000) {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline) {
    const state = await read();
    if (state?.state === "settled") return state.value;
    await sleep(150);
  }
  return { stillPending: true };
}

async function approveIfAsked(d: Driver, account?: string, wait = 4000) {
  const a = await d.approval(wait);
  if (!a) return null;
  await a.decide(true, account);
  return a.text.replace(/\s+/g, " ").trim();
}

async function run(tab: Tab, method: string, args: unknown[], d: Driver, frame?: string, account?: string) {
  const name = `${method}-${Math.random()}`;
  await tab.focus();
  for (let i = 0; i < 30 && !(await tab.eval("document.hasFocus()")); i++) await sleep(100);
  frame ? await jobIn(tab, frame, name, method, ...args) : await job(tab, name, method, ...args);
  const before = Date.now();
  const approval = await approveIfAsked(d, account);
  const read = () => (frame ? tab.frameEval(frame, `jobs[${JSON.stringify(name)}]`) : tab.eval(`jobs[${JSON.stringify(name)}]`));
  return { approval, value: await settle(read), ms: Date.now() - before };
}

const tally = async (d: Driver) => (await d.debug({ type: "status" })).tally;

const hostLog = () => (existsSync(`${dir}/host.log`) ? readFileSync(`${dir}/host.log`, "utf8").trim().split("\n").filter(Boolean).map((l) => JSON.parse(l)) : []);
const alive = (pid: number) => {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
};

const ext = `${targetDir}/ext/${which}`;
const d = which === "chromium" ? await chromiumDriver(dir, ext) : await firefoxDriver(dir, ext);
try {
  R.browser = d.name;
  R.version = d.version;
  R.unlock = await d.debug({ type: "unlock", mode: "session" });

  const rp = await d.open(`${base}/rp.html`);
  const frames = await d.open(`${base}/frames.html?frame=/rp.html`);
  await sleep(500);
  R.q1_1 = { top: await rp.eval("firstScriptSaw"), framesTop: await frames.eval("firstScriptSaw") };
  for (const f of ["none", "get", "both", "same"]) R.q1_1[`frame_${f}`] = await frames.frameEval(`f=${f}`, "firstScriptSaw");

  R.q3 = {};
  R.q3.register = await run(rp, "register", ["alice"], d);
  R.q3.authAllowList = await run(rp, "authenticate", ["alice"], d);
  R.q3.authDiscoverable = await run(rp, "authenticate", [undefined], d, undefined, "alice");
  await rp.focus();
  const declined = `decline-${Math.random()}`;
  await job(rp, declined, "register", "declined-user");
  const a = await d.approval(4000);
  await a?.decide(false);
  R.q3.declined = await settle(() => rp.eval(`jobs[${JSON.stringify(declined)}]`));

  R.q2 = { noHeader: {}, getDenyHeader: {} };
  for (const f of ["none", "get", "both", "same"]) {
    const t0 = await tally(d);
    const register = await run(frames, "register", [`user-${f}`], d, `f=${f}`);
    const authenticate = await run(frames, "authenticate", ["alice"], d, `f=${f}`);
    const t1 = await tally(d);
    R.q2.noHeader[f] = { register, authenticate, backgroundRequests: t1.webauthn - t0.webauthn, policyRefusals: t1.policyRefused - t0.policyRefused };
  }
  {
    const t0 = await tally(d);
    await frames.focus();
    const value = await frames.frameEval("f=both", `new Promise((r) => setTimeout(r, 6000)).then(async () => ({ activeBefore: navigator.userActivation.isActive, result: await rp.raw("create", { challenge: new Uint8Array(32), rp: { name: "x", id: "localhost" }, user: { id: new Uint8Array([7]), name: "late", displayName: "late" }, pubKeyCredParams: [{ type: "public-key", alg: -7 }] }) }))`);
    const t1 = await tally(d);
    R.q2.crossOriginCreateWithoutActivation = { value, backgroundRequests: t1.webauthn - t0.webauthn, policyRefusals: t1.policyRefused - t0.policyRefused };
  }
  const denied = await d.open(`${base}/frames.html?frame=/rp.html&pp=${encodeURIComponent("publickey-credentials-get=()")}`);
  await sleep(500);
  {
    const t0 = await tally(d);
    const authenticate = await run(denied, "authenticate", ["alice"], d);
    const t1 = await tally(d);
    R.q2.getDenyHeader.top = { authenticate, backgroundRequests: t1.webauthn - t0.webauthn, policyRefusals: t1.policyRefused - t0.policyRefused };
  }
  for (const f of ["none", "get", "both", "same"]) {
    const t0 = await tally(d);
    const authenticate = await run(denied, "authenticate", ["alice"], d, `f=${f}`);
    const t1 = await tally(d);
    R.q2.getDenyHeader[f] = { authenticate, backgroundRequests: t1.webauthn - t0.webauthn, policyRefusals: t1.policyRefused - t0.policyRefused };
  }
  await denied.close();
  await frames.close();

  R.q1 = {};
  const hostile = await d.open(`${base}/hostile.html`);
  await sleep(300);
  R.q1.hostileRegister = await run(hostile, "register", ["mallory"], d);
  R.q1.hostileAuth = await run(hostile, "authenticate", ["mallory"], d);
  await hostile.focus();
  R.q1.forgeOriginBank = await hostile.eval("hostile.forgeOrigin('get', 'bank.example')");
  const forged = hostile.eval("hostile.forgeOrigin('create', 'localhost')");
  const fa = await d.approval(4000);
  R.q1.forgeOriginApprovalText = fa?.text.replace(/\s+/g, " ").trim();
  await fa?.decide(true);
  const forgedReply = await forged;
  R.q1.forgeOriginClientData = forgedReply?.clientDataJSON ? JSON.parse(Buffer.from(forgedReply.clientDataJSON, "base64url").toString()) : forgedReply;

  await hostile.focus();
  const pendingName = "pending-eve";
  await hostile.eval(`rp.start(${JSON.stringify(pendingName)}, "register", "eve")`);
  const pendingApproval = await d.approval(4000);
  const forgedCount = await hostile.eval("hostile.forgeApprovals()");
  await sleep(2500);
  R.q1.forgeApprovals = {
    messagesPosted: forgedCount,
    jobAfterForgery: await hostile.eval(`jobs[${JSON.stringify(pendingName)}].state`),
    backgroundPending: (await d.debug({ type: "status" })).pending,
    forgedApprovalsSeenByBackground: (await tally(d)).forgedApprovals,
  };
  await pendingApproval?.decide(true);
  R.q1.forgeApprovals.afterRealClick = await settle(() => hostile.eval(`jobs[${JSON.stringify(pendingName)}]`));

  const secrets = (await d.debug({ type: "secrets" })).vault;
  const captured: string[] = await hostile.eval("captured");
  const forms = (b64url: string) => {
    const bytes = Buffer.from(b64url, "base64url");
    return [b64url, bytes.toString("hex"), bytes.toString("base64")];
  };
  const own = new Set(secrets.credentials.filter((c: any) => c.rpId === "localhost" && ["mallory", "eve"].includes(c.userName)).map((c: any) => c.credentialId));
  const needles: Record<string, string[]> = {};
  for (const c of secrets.credentials) {
    needles[`secretKey:${c.userName}`] = [c.secretKey, Buffer.from(c.secretKey, "hex").toString("base64url"), Buffer.from(c.secretKey, "hex").toString("base64")];
    if (!own.has(c.credentialId)) {
      needles[`credentialId:${c.userName}`] = forms(c.credentialId);
      needles[`userHandle:${c.userName}`] = forms(c.userHandle);
      needles[`userName:${c.userName}`] = [c.userName];
    }
  }
  for (const n of secrets.notes) needles[`note:${n.title}`] = [n.secret];
  const blob = captured.join("\n");
  R.q1.capture = { entries: captured.length, bytes: blob.length, leaks: Object.entries(needles).filter(([, values]) => values.some((v) => v.length >= 8 && blob.includes(v))).map(([k]) => k), needlesChecked: Object.keys(needles).length, sample: captured.slice(0, 3).map((c) => c.slice(0, 160)) };
  const bank = secrets.credentials.find((c: any) => c.rpId === "bank.example");
  const bankId = Array.from(Buffer.from(bank.credentialId, "base64url"));
  await hostile.focus();
  R.q1.bankIdFromLocalhost = await hostile.eval(`rp.raw("get", { challenge: new Uint8Array(32), rpId: "localhost", allowCredentials: [{ type: "public-key", id: new Uint8Array(${JSON.stringify(bankId)}) }] })`);
  R.q1.bankRpIdFromLocalhost = await hostile.eval(`rp.raw("get", { challenge: new Uint8Array(32), rpId: "bank.example" })`);
  R.q1.suffixTrick = await hostile.eval(`rp.raw("get", { challenge: new Uint8Array(32), rpId: "calhost" })`);

  await hostile.close();

  const forge = await d.open(`${base}/forge-parent.html`);
  await sleep(800);
  const t0 = await tally(d);
  await forge.focus();
  await forge.frameEval("forge-child", "forgeParent()");
  const childApproval = await d.approval(3000);
  const t1 = await tally(d);
  await forge.focus();
  await forge.eval("selfPost()");
  const control = await d.approval(4000);
  const t2 = await tally(d);
  R.q1.childForgery = { approvalShown: Boolean(childApproval), backgroundRequestsFromChildForgery: t1.webauthn - t0.webauthn, controlFromSameWindowReachedBackground: t2.webauthn - t1.webauthn, controlApprovalShown: Boolean(control) };
  await childApproval?.decide(false);
  await control?.decide(false);
  await forge.close();

  const ip = await d.open("http://127.0.0.1:47801/rp.html");
  await sleep(300);
  await ip.focus();
  R.q1.ipOrigin = {
    getDefaultRpId: await ip.eval(`rp.raw("get", { challenge: new Uint8Array(32) })`),
    createLocalhostRpId: await ip.eval(`rp.raw("create", { challenge: new Uint8Array(32), rp: { name: "x", id: "localhost" }, user: { id: new Uint8Array([1]), name: "ip", displayName: "ip" }, pubKeyCredParams: [{ type: "public-key", alg: -7 }] })`),
  };
  await ip.close();

  R.refusals = (await d.debug({ type: "status" })).refusals;
  R.q5 = { manifestDirs: installHosts(d, dir) };
  R.q5.ping = await d.debug({ type: "native" });
  await sleep(1500);
  R.q5.denied = await d.debug({ type: "native", host: "gg.scala.obsidian.s4spike_denied" });
  R.q5.missing = await d.debug({ type: "native", host: "gg.scala.obsidian.s4spike_missing" });
  const log = hostLog();
  R.q5.hostLog = log.map((e) => ({ event: e.event, pid: e.pid, argv: e.argv }));
  R.q5.pingHostExitedAfterDisconnect = log.some((e) => e.event === "exit" && e.pid === R.q5.ping?.reply?.pid);
  R.q5.anyHostStillRunning = [...new Set(log.map((e) => e.pid))].filter(alive);
} finally {
  await d.close();
  R.afterCloseHostsRunning = [...new Set(hostLog().map((e) => e.pid))].filter(alive);
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(`${targetDir}/results`, { recursive: true });
  writeFileSync(`${targetDir}/results/scenario-${which}.json`, JSON.stringify(R, null, 1));
  console.log(JSON.stringify(R, null, 1));
}
