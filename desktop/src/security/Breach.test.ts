import { describe, expect, test } from 'bun:test';
import type { BreachPlan } from '../api';
import { proxyNotice, refusedHere, refusedSaid } from './Breach';

const plan = (over: Partial<BreachPlan> = {}): BreachPlan => ({
  source: 'https://api.pwnedpasswords.com',
  pinned: null,
  consent: 'pending',
  generation: 0,
  unknown: false,
  refused: false,
  proxyRefused: false,
  passwords: 3,
  lookups: 3,
  weekly: false,
  ...over
});

describe('a breach source that leads back to this device', () => {
  test('the announcement names the service when no mirror is set', () => {
    expect(refusedSaid(plan({ refused: true }))).toBe(
      'Breach check stopped before connecting. The address for Have I Been Pwned leads to this device. No part of any password was sent.'
    );
  });

  test('the announcement blames the setting when a mirror is set', () => {
    expect(refusedSaid(plan({ refused: true, pinned: 'http://127.0.0.1:8080' }))).toBe(
      'Breach check stopped before connecting. The list set by your server leads to this device. No part of any password was sent.'
    );
  });

  test('the plan alone is enough to show the refusal, and an ordinary blocked run is not it', () => {
    expect(refusedHere(plan({ refused: true }), null, 'on')).toBe(true);
    expect(refusedHere(plan({ refused: true }), null, 'pending')).toBe(true);
    expect(refusedHere(plan(), { state: 'blocked', here: true }, 'on')).toBe(true);
    expect(refusedHere(plan(), { state: 'blocked' }, 'on')).toBe(false);
    expect(refusedHere(plan(), { state: 'failed', answered: 1, lookups: 3 }, 'on')).toBe(false);
  });

  test('turning the check off wins over a source that leads here', () => {
    expect(refusedHere(plan({ refused: true }), null, 'off')).toBe(false);
    expect(refusedHere(plan(), { state: 'blocked', here: true }, 'off')).toBe(false);
  });
});

describe('a proxy that would resolve the breach source', () => {
  test('the plan and a later refusal name only the affected host', () => {
    const source = 'https://mirror.example.org/list';
    const notice = proxyNotice(plan({ source, proxyRefused: true }), null);
    expect(notice).toContain('Exclude mirror.example.org from the proxy');
    expect(proxyNotice(plan({ source }), { state: 'proxy', source })).toBe(notice);
    expect(proxyNotice(plan(), { state: 'proxy', source })).toBeNull();
  });

  test('off, local refusal and incomplete runs do not claim a proxy block', () => {
    expect(proxyNotice(plan({ proxyRefused: true, consent: 'off' }), null)).toBeNull();
    expect(proxyNotice(plan({ refused: true }), null)).toBeNull();
    expect(proxyNotice(plan(), { state: 'failed', answered: 1, lookups: 3 })).toBeNull();
  });
});
