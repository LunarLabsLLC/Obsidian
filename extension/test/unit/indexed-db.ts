export function mockIndexedDb() {
  const indexed = new Map<string, unknown>();
  let writeFails = false;
  Object.assign(globalThis, {
    indexedDB: {
      open: () => {
        const request = {
          onsuccess: () => {},
          result: {
            close: () => {},
            transaction: () => {
              let aborted = false;
              const transaction = {
                error: new Error("fixture write failed"),
                oncomplete: () => {},
                onabort: () => {},
                objectStore: () => ({
                  get: (key: string) => {
                    const read = { result: indexed.get(key), onsuccess: () => {} };
                    queueMicrotask(() => read.onsuccess());
                    return read;
                  },
                  put: (value: unknown, key: string) => {
                    if (writeFails) aborted = true;
                    else indexed.set(key, structuredClone(value));
                    return {};
                  },
                }),
              };
              queueMicrotask(() => queueMicrotask(() => (aborted ? transaction.onabort() : transaction.oncomplete())));
              return transaction;
            },
          },
        };
        queueMicrotask(() => request.onsuccess());
        return request;
      },
    },
  });
  return {
    indexed,
    failWrites: (fail: boolean) => {
      writeFails = fail;
    },
  };
}
