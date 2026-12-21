import { expect, test } from 'bun:test';
import type { RestoreSummary } from '../api';

Object.assign(globalThis, { window: globalThis });
const { additions, detailLine, unchangedLine } = await import('./RestoreBackup');

const summary = (counts: Partial<RestoreSummary>): RestoreSummary => ({
  vaultsCreated: 0,
  foldersCreated: 0,
  added: 0,
  addedInTrash: 0,
  duplicates: 0,
  destinations: [],
  ...counts
});

test('the add action names the items, or the structure when no item is new', () => {
  expect(additions(summary({ added: 42, vaultsCreated: 1 }))).toBe('42 items');
  expect(additions(summary({ added: 1 }))).toBe('1 item');
  expect(additions(summary({ vaultsCreated: 2, foldersCreated: 3, duplicates: 4 }))).toBe('2 vaults and 3 folders');
  expect(additions(summary({ foldersCreated: 1 }))).toBe('1 folder');
  expect(additions(summary({ duplicates: 49 }))).toBe('');
});

test('the detail line leaves out zeros and counts trash inside the added items', () => {
  expect(detailLine(summary({ added: 42, addedInTrash: 2, vaultsCreated: 1, foldersCreated: 3 }))).toBe(
    '1 new vault · 3 new folders · 2 of the 42 items go to Trash'
  );
  expect(detailLine(summary({ added: 42, addedInTrash: 1 }))).toBe('1 of the 42 items goes to Trash');
  expect(detailLine(summary({ added: 3, addedInTrash: 3 }))).toBe('All 3 items go to Trash');
  expect(detailLine(summary({ added: 1, addedInTrash: 1 }))).toBe('The item goes to Trash');
  expect(detailLine(summary({ added: 5 }))).toBe('');
});

test('a backup with nothing new says so for one item and for many', () => {
  expect(unchangedLine(1)).toBe('The item is already here.');
  expect(unchangedLine(49)).toBe('All 49 items are already here.');
});
