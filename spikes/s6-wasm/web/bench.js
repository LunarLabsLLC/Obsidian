import init, * as core from "../pkg/core.js";

const expected = {
  standard: "8b1e931787e2361b18ed655389a7a13d85257ac4b388eb6d0e6ccf939c06f3a7",
  constrained: "c9c77d8fe36a30c5be5be2cf3e3eccb73af4da70ac5588a22f5fceef9ae6f844",
};
const runs = Number(new URLSearchParams(location.search).get("runs") ?? 5);
const result = { spike: "s6", page: location.pathname, crossOriginIsolated, hardwareConcurrency: navigator.hardwareConcurrency };
try {
  const t0 = performance.now();
  const wasm = await init();
  result.initMs = performance.now() - t0;
  const mib = () => wasm.memory.buffer.byteLength / 1048576;
  result.memoryAfterInitMiB = mib();
  const a = core.random_hex();
  const b = core.random_hex();
  result.random = { sample: a, distinct: a !== b, length: a.length };
  result.opaqueRequestLen = core.opaque_request_len("correct horse battery staple");
  result.itemRoundTrip = core.seal_and_open_item("Example login");
  if (core.generate_password) {
    const generated = core.generate_password(24);
    result.generator = { length: generated.length, strengthOfGenerated: core.strength(generated), strengthOfWeak: core.strength("password1") };
  }
  const salt = new Uint8Array(16).fill(7);
  result.argon2 = {};
  for (const profile of ["constrained", "standard"]) {
    const times = [];
    let fingerprint;
    for (let i = 0; i < runs; i++) {
      const start = performance.now();
      fingerprint = core.argon2_fingerprint("correct horse battery staple", salt, profile);
      times.push(Math.round(performance.now() - start));
    }
    const sorted = [...times].sort((x, y) => x - y);
    result.argon2[profile] = { times, medianMs: sorted[Math.floor(sorted.length / 2)], matchesNative: fingerprint === expected[profile], wasmMemoryMiB: mib() };
  }
  if (core.vault_create_in_memory) {
    try {
      result.vault = { ok: core.vault_create_in_memory("correct horse battery staple") };
    } catch (error) {
      result.vault = { error: String(error) };
    }
  }
  result.ok = true;
} catch (error) {
  result.ok = false;
  result.error = `${error}\n${error?.stack ?? ""}`;
}
document.getElementById("out").textContent = JSON.stringify(result, null, 2);
await fetch("/result", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(result) });
