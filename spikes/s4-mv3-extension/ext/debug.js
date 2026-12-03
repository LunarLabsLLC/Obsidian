const api = globalThis.browser ?? chrome;
window.s4 = (message) => api.runtime.sendMessage(message);
