import { expect, test } from 'bun:test';

Object.assign(globalThis, { window: globalThis });
const { ignoredColumnsLine, skippedLine } = await import('./Import');

test('the review screen says which entries the parser dropped and why', () => {
  expect(skippedLine([])).toBeNull();
  expect(skippedLine([{ title: 'Office door', reason: 'item type 6 is not supported' }])).toBe(
    '1 entry is not imported: Office door (item type 6 is not supported).'
  );
  expect(
    skippedLine([
      { title: 'Office door', reason: 'item type 6 is not supported' },
      { title: null, reason: 'larger than an item can be' }
    ])
  ).toBe(
    '2 entries are not imported: Office door (item type 6 is not supported), untitled entry (larger than an item can be).'
  );
  expect(
    skippedLine(Array.from({ length: 5 }, (_, index) => ({ title: `Entry ${index}`, reason: 'in the trash' })))
  ).toContain(', and 2 more.');
});

test('the review screen names the CSV columns the parser ignored', () => {
  expect(ignoredColumnsLine([])).toBeNull();
  expect(ignoredColumnsLine(['loyalty_points'])).toBe('1 column in this file is not imported: loyalty_points.');
  expect(ignoredColumnsLine(['loyalty_points', 'reward_tier'])).toBe(
    '2 columns in this file are not imported: loyalty_points, reward_tier.'
  );
});
