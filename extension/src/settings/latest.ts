export function latestOnly<T>(load: () => Promise<T>, apply: (value: T) => void): () => Promise<void> {
  let newest = 0;
  return async () => {
    newest += 1;
    const mine = newest;
    const value = await load();
    if (mine === newest) apply(value);
  };
}
