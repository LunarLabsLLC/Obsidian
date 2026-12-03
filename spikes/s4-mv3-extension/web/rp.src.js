import { startAuthentication, startRegistration } from "@simplewebauthn/browser";

const api = (path, body) => fetch(`/api/${path}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) }).then((r) => r.json());
const caught = (error) => ({ error: error.name, message: error.message, cause: error.cause?.name });

window.rp = {
  async register(user) {
    const optionsJSON = await api("reg/options", { user });
    try {
      const response = await startRegistration({ optionsJSON });
      return { result: await api("reg/verify", { user, response }) };
    } catch (error) {
      return caught(error);
    }
  },
  async authenticate(user) {
    const sid = crypto.randomUUID();
    const optionsJSON = await api("auth/options", { sid, user });
    try {
      const response = await startAuthentication({ optionsJSON });
      const result = await api("auth/verify", { sid, response });
      const replay = await api("auth/verify", { sid, response });
      const fresh = crypto.randomUUID();
      await api("auth/options", { sid: fresh, user });
      const replayFresh = await api("auth/verify", { sid: fresh, response });
      return { allowCredentials: optionsJSON.allowCredentials?.length ?? 0, result, replay, replayFresh };
    } catch (error) {
      return caught(error);
    }
  },
};
window.jobs = {};
window.rp.start = (name, method, ...args) => {
  window.jobs[name] = { state: "pending" };
  const timer = new Promise((resolve) => setTimeout(() => resolve({ hang: true }), 180000));
  Promise.race([window.rp[method](...args), timer]).then((value) => (window.jobs[name] = { state: "settled", value }));
  return true;
};
window.rp.raw = async (kind, publicKey) => {
  try {
    const credential = await navigator.credentials[kind]({ publicKey });
    return { resolved: credential.id };
  } catch (error) {
    return caught(error);
  }
};
document.documentElement.dataset.rp = "ready";
