import init, * as core from "./pkg/core.js";

const runtime = globalThis.browser ?? globalThis.chrome;

async function main() {
  const result = { spike: "s6", context: typeof ServiceWorkerGlobalScope !== "undefined" && self instanceof ServiceWorkerGlobalScope ? "service-worker" : "background-page", manifest: runtime.runtime.getManifest().name };
  try {
    const t0 = performance.now();
    await init();
    result.initMs = Math.round(performance.now() - t0);
    result.random = core.random_hex();
    result.itemRoundTrip = core.seal_and_open_item("Example login");
    const salt = new Uint8Array(16).fill(7);
    for (const profile of ["constrained", "standard"]) {
      const start = performance.now();
      const fingerprint = core.argon2_fingerprint("correct horse battery staple", salt, profile);
      result[profile] = { ms: Math.round(performance.now() - start), fingerprint };
    }
    result.ok = true;
  } catch (error) {
    result.ok = false;
    result.error = `${error}\n${error?.stack ?? ""}`;
}
  await fetch("http://127.0.0.1:47613/result", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(result) });
}

main();
