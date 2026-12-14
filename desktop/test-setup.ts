if (typeof window === 'undefined') {
  Object.assign(globalThis, { window: globalThis });
}
