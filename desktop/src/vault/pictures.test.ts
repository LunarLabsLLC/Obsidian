import { expect, test } from 'bun:test';
import { letterPair, pictureOf } from '../../../design/pictures';

test('recognised hosts share a picture and lookalike words do not', () => {
  expect(pictureOf('mail.example.com')).toBe(0);
  expect(pictureOf('GitHub.com')).toBe(1);
  expect(pictureOf('shop.example.net')).toBe(2);
  expect(pictureOf('examplebank.example')).toBe(3);
  expect(pictureOf('streaming.example')).toBe(5);
  for (const host of ['mailbox-parts.example', 'digital.example', 'workshop.example', null]) {
    expect(pictureOf(host)).toBe(-1);
  }
});

test('letter colours follow the host and fall back to the title', () => {
  expect(letterPair('ab', 'x')).toBe((97 * 31 + 98) % 4);
  expect(letterPair(null, 'AB')).toBe(letterPair('ab', ''));
});
