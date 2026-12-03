async function nativeProbe(kind, mode) {
  const publicKey = { challenge: new Uint8Array(16) };
  if (kind === "create") Object.assign(publicKey, { rp: { name: "x" }, user: { id: new Uint8Array(4), name: "x", displayName: "x" }, pubKeyCredParams: [{ type: "public-key", alg: -7 }] });
  const options = { publicKey };
  if (mode === "rpid") kind === "create" ? (publicKey.rp.id = "probe.invalid") : (publicKey.rpId = "probe.invalid");
  if (mode === "abort") options.signal = AbortSignal.abort();
  try { await navigator.credentials[kind](options); return "resolved"; } catch (e) { return e.name; }
}
async function probe() {
  const fp = document.featurePolicy;
  const pp = document.permissionsPolicy;
  return {
    origin: location.origin,
    top: window === top,
    featurePolicy: typeof fp,
    permissionsPolicy: typeof pp,
    fpGet: fp?.allowsFeature?.("publickey-credentials-get"),
    fpCreate: fp?.allowsFeature?.("publickey-credentials-create"),
    getRpid: await nativeProbe("get", "rpid"),
    getAbort: await nativeProbe("get", "abort"),
    createRpid: await nativeProbe("create", "rpid"),
    createAbort: await nativeProbe("create", "abort"),
  };
}
window.probe = probe;
