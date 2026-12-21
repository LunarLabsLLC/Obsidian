import { expect, test } from 'bun:test';

Object.assign(globalThis, { window: globalThis });
const { formatRecoveryKey, formatSecretKey } = await import('./SecretKeyField');

test('secret keys are grouped, cleaned and capped at 32 characters', () => {
  expect(formatSecretKey('s1-abcd efgh')).toBe('ABCD-EFGH');
  expect(formatSecretKey('S1-BACJ-SSMC-HCMQ-Y413-V3SD-2NBZ-MQ09-F270')).toBe('BACJ-SSMC-HCMQ-Y413-V3SD-2NBZ-MQ09-F270');
  expect(formatSecretKey('S1BACJSSMCHCMQY413V3SD2NBZMQ09F270')).toBe('BACJ-SSMC-HCMQ-Y413-V3SD-2NBZ-MQ09-F270');
  expect(formatSecretKey('oil')).toBe('011');
  expect(formatSecretKey('x'.repeat(40) + '1'.repeat(40))).toHaveLength(39);
});

test('recovery keys keep all 14 groups and have no prefix to strip', () => {
  expect(formatRecoveryKey('s1ab cdef\nghjk')).toBe('S1AB-CDEF-GHJK');
  expect(formatRecoveryKey('oil')).toBe('011');
  expect(formatRecoveryKey('abcd'.repeat(20))).toBe(Array(14).fill('ABCD').join('-'));
});
