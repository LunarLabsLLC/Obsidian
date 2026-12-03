import { readFileSync } from "node:fs";
import { generateAuthenticationOptions, generateRegistrationOptions, verifyAuthenticationResponse, verifyRegistrationResponse } from "@simplewebauthn/server";

const root = import.meta.dir;
const built = `${root}/../target/web`;
const base = Number(process.env.PORT ?? 47801);
const rpID = "localhost";
const expectedOrigin = [`http://localhost:${base}`, `http://localhost:${base + 1}`];
const types: Record<string, string> = { html: "text/html; charset=utf-8", js: "text/javascript", json: "application/json" };
const users = new Map<string, { id: string; credentials: { id: string; publicKey: Uint8Array; counter: number }[]; challenge?: string }>();
const sessions = new Map<string, { challenge: string; user?: string }>();

const user = (name: string) => {
  if (!users.has(name)) users.set(name, { id: Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString("base64url"), credentials: [] });
  return users.get(name)!;
};

async function rp(path: string, body: any) {
  if (path === "reg/options") {
    const account = user(body.user);
    const options = await generateRegistrationOptions({ rpName: "S4 spike RP", rpID, userName: body.user, userID: Buffer.from(account.id, "base64url"), attestationType: "none", supportedAlgorithmIDs: [-7], authenticatorSelection: { residentKey: "required", userVerification: "preferred" }, excludeCredentials: account.credentials.map((c) => ({ id: c.id })) });
    account.challenge = options.challenge;
    return options;
  }
  if (path === "reg/verify") {
    const account = user(body.user);
    const expectedChallenge = account.challenge!;
    account.challenge = undefined;
    const verification = await verifyRegistrationResponse({ response: body.response, expectedChallenge, expectedOrigin, expectedRPID: rpID, expectedTopOrigin: expectedOrigin[0], requireUserVerification: true });
    const info = verification.registrationInfo;
    if (verification.verified && info) account.credentials.push({ id: info.credential.id, publicKey: info.credential.publicKey, counter: info.credential.counter });
    return { verified: verification.verified, fmt: info?.fmt, aaguid: info?.aaguid, deviceType: info?.credentialDeviceType, backedUp: info?.credentialBackedUp, userVerified: info?.userVerified, origin: info?.origin, rpID: info?.rpID, alg: -7, credentialId: info?.credential.id };
  }
  if (path === "auth/options") {
    const options = await generateAuthenticationOptions({ rpID, userVerification: "preferred", allowCredentials: body.user ? user(body.user).credentials.map((c) => ({ id: c.id })) : [] });
    sessions.set(body.sid, { challenge: options.challenge, user: body.user });
    return options;
  }
  if (path === "auth/verify") {
    const session = sessions.get(body.sid);
    sessions.delete(body.sid);
    if (!session) return { verified: false, error: "no pending challenge (replay)" };
    const owner = [...users.entries()].find(([, u]) => u.credentials.some((c) => c.id === body.response.id));
    if (!owner) return { verified: false, error: "unknown credential" };
    const credential = owner[1].credentials.find((c) => c.id === body.response.id)!;
    try {
      const verification = await verifyAuthenticationResponse({ response: body.response, expectedChallenge: session.challenge, expectedOrigin, expectedRPID: rpID, expectedTopOrigin: expectedOrigin[0], credential, requireUserVerification: true });
      if (verification.verified) credential.counter = verification.authenticationInfo.newCounter;
      return { verified: verification.verified, user: owner[0], userHandleMatches: body.response.response.userHandle === owner[1].id, userHandleReturned: Boolean(body.response.response.userHandle), deviceType: verification.authenticationInfo.credentialDeviceType, backedUp: verification.authenticationInfo.credentialBackedUp, userVerified: verification.authenticationInfo.userVerified, origin: verification.authenticationInfo.origin };
    } catch (error) {
      return { verified: false, error: String(error) };
    }
  }
  return { error: "unknown" };
}

const handler = async (request: Request) => {
  const url = new URL(request.url);
  if (url.pathname.startsWith("/api/") && request.method === "POST") {
    try {
      return Response.json(await rp(url.pathname.slice(5), await request.json()));
    } catch (error) {
      return Response.json({ verified: false, error: String(error) });
    }
  }
  const name = url.pathname === "/" ? "/rp.html" : url.pathname;
  if (name.includes("..")) return new Response("no", { status: 400 });
  for (const dir of [root, built]) {
    try {
      const body = readFileSync(`${dir}${name}`);
      const headers: Record<string, string> = { "content-type": types[name.split(".").pop()!] ?? "application/octet-stream", "cache-control": "no-store" };
      const pp = url.searchParams.get("pp");
      if (pp) headers["permissions-policy"] = pp;
      return new Response(body, { headers });
    } catch {}
  }
  return new Response("not found", { status: 404 });
};
for (const port of [base, base + 1]) Bun.serve({ hostname: "127.0.0.1", port, fetch: handler });
console.log(`serving ${base} ${base + 1}`);
