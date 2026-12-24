import { describe, expect, test } from 'bun:test';
import { ACCOUNT_BLOCKED_TEXT, accountName, errorText, formatAccountId, groupAccountId, type Status } from './api';

const ACCOUNT_ID = '3f9a1c0e5b7d42a8961e0c4d7fb25a13';

const status = (email: string | null, server: string | null): Status => ({
  exists: true,
  unlocked: true,
  account: ACCOUNT_ID,
  email,
  server,
  protection: 'secret-service',
  deviceUnlock: 'unsupported',
  autoLockMinutes: 5,
  lockWatch: { sessionLock: 'unknown', suspend: 'unknown' }
});

describe('accountName', () => {
  test('prefers the contact email', () => {
    expect(accountName(status('owner@example.com', 'https://vault.example.com'))).toBe('owner@example.com');
  });

  test('names the server host when a synced device kept no email', () => {
    expect(accountName(status(null, 'https://vault.example.com:8443'))).toBe('vault.example.com:8443');
  });

  test('has no name for a vault that is not synced', () => {
    expect(accountName(status(null, null))).toBeNull();
  });
});

describe('formatAccountId', () => {
  test('groups what is typed in fours and keeps only hex', () => {
    expect(formatAccountId('  3F9A-1c0e 5b7d42A8961e0c4d7fb25a13  ')).toBe('3f9a 1c0e 5b7d 42a8 961e 0c4d 7fb2 5a13');
  });

  test('stops at 32 characters', () => {
    expect(formatAccountId(`${ACCOUNT_ID}ffff`).replace(/ /g, '')).toBe(ACCOUNT_ID);
  });
});

describe('groupAccountId', () => {
  test('splits a stored id into 8 groups of 4', () => {
    expect(groupAccountId(ACCOUNT_ID)).toEqual(['3f9a', '1c0e', '5b7d', '42a8', '961e', '0c4d', '7fb2', '5a13']);
  });
});

describe('errorText', () => {
  test('explains account-blocked plainly without blaming credentials or the network', () => {
    const text = errorText({ code: 'account-blocked' });
    expect(text).toBe(ACCOUNT_BLOCKED_TEXT);
    expect(text.toLowerCase()).toContain('blocked');
    expect(text.toLowerCase()).toContain('export');
  });
});
