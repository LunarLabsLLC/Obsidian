import { expect, test } from 'bun:test';

Object.assign(globalThis, { window: globalThis });
const { unsyncedLine } = await import('./SignOut');

test('the sign-out dialog says how many changes have not synced', () => {
  expect(unsyncedLine(0)).toBeNull();
  expect(unsyncedLine(1)).toBe('1 change on this device has not synced yet and is removed too.');
  expect(unsyncedLine(3)).toBe('3 changes on this device have not synced yet and are removed too.');
  expect(unsyncedLine(null)).toContain('Unlock and sync first');
});
