import init, { WasmLogin, WasmSignup } from "../pkg/opaque.js";

const params = new URLSearchParams(location.search);
const password = params.get("password");
const result = { spike: "s7", side: "wasm", mode: params.get("mode") };

async function post(path, body) {
  const response = await fetch(path, { method: "POST", headers: { "content-type": "application/cbor" }, body });
  if (!response.ok) throw new Error(`${path}: ${response.status} ${await response.text()}`);
  return new Uint8Array(await response.arrayBuffer());
}

try {
  await init();
  const start = performance.now();
  if (result.mode === "signup") {
    const signup = new WasmSignup(password, params.get("profile"));
    const done = signup.finish(await post("/v1/auth/opaque/register/start", signup.start_body()));
    await post("/v1/auth/opaque/register/finish", done.finish_body);
    Object.assign(result, { account: done.account, secret_key: done.secret_key, root_fingerprint: done.root_fingerprint });
  } else {
    result.account = params.get("account");
    const login = new WasmLogin(result.account, params.get("sk"), password);
    const finalization = login.finish(await post("/v1/auth/opaque/login/start", login.start_body()));
    result.root_fingerprint = login.open(await post("/v1/auth/opaque/login/finish", finalization));
  }
  result.ms = Math.round(performance.now() - start);
  result.ok = true;
} catch (error) {
  result.ok = false;
  result.error = `${error}\n${error?.stack ?? ""}`;
}
document.getElementById("out").textContent = JSON.stringify(result, null, 2);
await fetch("/result", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(result) });
