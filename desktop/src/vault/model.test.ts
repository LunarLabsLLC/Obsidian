import { describe, expect, test } from 'bun:test';
import type { ItemSummary } from '../api';
import { fieldLabel, initials, matches, recency, typeOf, userLabel, versionText } from './model';

const at = (text: string) => new Date(text).getTime() / 1000;

describe('recency', () => {
  const now = at('2026-12-03T09:00:00');

  test('uses calendar days for today', () => {
    expect(recency(at('2026-12-03T00:30:00'), now)).toBe('Today');
    expect(recency(at('2026-12-02T23:30:00'), now)).toBe('Last 7 days');
  });

  test('uses the calendar year for earlier this year', () => {
    expect(recency(at('2026-11-20T09:00:00'), now)).toBe('Last 30 days');
    expect(recency(at('2026-02-01T09:00:00'), now)).toBe('Earlier this year');
    expect(recency(at('2025-12-20T09:00:00'), now)).toBe('Older');
  });
});

describe('matches', () => {
  const item: ItemSummary = {
    handle: 1,
    vault: 'personal',
    kind: 'login',
    title: 'Example Mail',
    sub: 'mara@example.com',
    host: 'mail.example.com',
    favourite: false,
    copyable: ['password'],
    tags: ['email'],
    created: 0,
    updated: 0,
    trashed: false
  };

  test('searches title, subtitle, host, type and tags', () => {
    for (const query of ['example mail', 'MARA@', 'mail.example', 'login', 'email', '  ']) {
      expect(matches(item, query)).toBe(true);
    }
    expect(matches(item, 'bank')).toBe(false);
  });
});

describe('labels', () => {
  test('template fields get labels and custom fields keep their name', () => {
    expect(fieldLabel('login', 'email')).toBe('Email');
    expect(fieldLabel('login', 'username')).toBe('Username');
    expect(fieldLabel('login', 'Recovery email')).toBe('Recovery email');
  });

  test('unknown kinds still get a readable type', () => {
    expect(typeOf('tax-record').label).toBe('Tax record');
  });

  test('initials come from the name part of an email', () => {
    expect(initials('mara.demo@example.com')).toBe('MD');
    expect(initials('')).toBe('?');
  });
});

describe('item menu and history wording', () => {
  test('the copy action is named after the field it copies', () => {
    expect(userLabel('email')).toBe('Email');
    expect(userLabel('username')).toBe('Username');
  });

  test('versions say what changed in plain words', () => {
    const version = { saved: 1, created: false, title: false, fields: [] };
    expect(versionText('login', { ...version, created: true })).toBe('Created');
    expect(versionText('login', version)).toBe('Edited');
    expect(
      versionText('login', {
        ...version,
        title: true,
        fields: [
          { name: 'password', kind: 'hidden', change: 'changed' },
          { name: 'url', kind: 'url', change: 'removed' },
          { name: 'Recovery email', kind: 'email', change: 'added' }
        ]
      })
    ).toBe('Title changed, password changed, website removed, recovery email added');
    expect(
      versionText('card', {
        ...version,
        fields: [
          { name: 'number', kind: 'hidden', change: 'changed' },
          { name: 'pin', kind: 'hidden', change: 'added' }
        ]
      })
    ).toBe('Card number changed, PIN added');
  });
});
