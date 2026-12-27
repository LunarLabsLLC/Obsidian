import { describe, expect, test } from 'bun:test';
import type { ItemSummary, SecurityEntry, VaultView } from '../api';
import { byItem, type Finding, findingsOf, label, reuseGroups, sentence, subjects } from './model';

const VAULTS: VaultView[] = [{ id: 'personal', name: 'Personal', icon: 'home', personal: true }];

const item = (handle: number, title: string, sub = ''): ItemSummary => ({
  handle,
  vault: 'personal',
  kind: 'login',
  title,
  sub,
  host: null,
  favourite: false,
  copyable: [],
  tags: [],
  created: 0,
  updated: 0,
  trashed: false
});

const ITEMS = [
  item(1, 'Shop Example', 'mara@example.com'),
  item(2, 'NAS admin'),
  item(3, 'Example Works SSO'),
  item(4, 'Git Forge'),
  item(5, 'Streaming Example')
];

const FOUND = subjects(ITEMS, VAULTS);

const entry = (handle: number, findings: SecurityEntry['findings'], peers: number[] = []): SecurityEntry => ({
  handle,
  vault: 'personal',
  vaultName: 'Personal',
  title: '',
  sub: '',
  host: null,
  editable: true,
  findings,
  sharesPasswordWith: peers
});

describe('label', () => {
  const made = (check: Finding['check'], score: number | null): Finding => ({
    subject: FOUND.get(1) as Finding['subject'],
    editable: true,
    check,
    score,
    dismissed: false,
    peers: []
  });

  test('uses the strength meter words for a weak finding', () => {
    expect(label(made('weak', 0))).toBe('Weak');
    expect(label(made('weak', 1))).toBe('Weak');
    expect(label(made('weak', 2))).toBe('Fair');
  });

  test('names the other two checks', () => {
    expect(label(made('breached', null))).toBe('In a breach list');
    expect(label(made('reused', null))).toBe('Reused');
  });
});

describe('sentence', () => {
  const titleOf = (handle: number) => FOUND.get(handle)?.title;
  const reused = (peers: number[]): Finding => ({
    subject: FOUND.get(1) as Finding['subject'],
    editable: true,
    check: 'reused',
    score: null,
    dismissed: false,
    peers
  });

  test('names up to three items that share a password', () => {
    expect(sentence(reused([3]), titleOf)).toBe('Same password as Example Works SSO.');
    expect(sentence(reused([3, 4]), titleOf)).toBe('Same password as Example Works SSO and Git Forge.');
  });

  test('counts the rest from four items on', () => {
    expect(sentence(reused([3, 4, 5]), titleOf)).toBe('Same password as Example Works SSO and 2 other items.');
  });

  test('says what a weak or breached password means', () => {
    const weak = { ...reused([]), check: 'weak' as const, score: 2 };
    expect(sentence(weak, titleOf)).toBe('Could be guessed with enough tries.');
    expect(sentence({ ...weak, score: 1 }, titleOf)).toBe('Easy to guess.');
    expect(sentence({ ...reused([]), check: 'breached' as const }, titleOf)).toBe(
      'The password is known. Change this one first.'
    );
  });
});

describe('findingsOf', () => {
  test('keeps dismissed findings apart and adds the breach findings the report carries', () => {
    const { active, dismissed } = findingsOf(
      [
        entry(1, [{ check: 'weak', score: 1, dismissed: false }]),
        entry(2, [{ check: 'weak', score: 0, dismissed: true }])
      ],
      FOUND,
      [1, 3],
      true
    );
    expect(active.map(finding => [finding.subject.handle, finding.check])).toEqual([
      [1, 'weak'],
      [1, 'breached'],
      [3, 'breached']
    ]);
    expect(dismissed.map(finding => finding.subject.handle)).toEqual([2]);
  });

  test('cached breaches respect item permissions and the session even without a matching entry', () => {
    const item = {
      ...entry(1, [
        { check: 'weak', score: 1, dismissed: false },
        { check: 'reused', score: null, dismissed: true }
      ]),
      editable: false
    };
    const { active, dismissed } = findingsOf([item], FOUND, [1, 2], true);
    expect(active.map(finding => finding.editable)).toEqual([false, false, true]);
    expect(dismissed[0].editable).toBe(false);
    expect(findingsOf([], FOUND, [2], false).active[0].editable).toBe(false);
  });

  test('does not show a breach finding the report says is dismissed', () => {
    const { active, dismissed } = findingsOf(
      [entry(1, [{ check: 'breached', score: null, dismissed: true }])],
      FOUND,
      [1],
      true
    );
    expect(active).toEqual([]);
    expect(dismissed.map(finding => finding.check)).toEqual(['breached']);
  });

  test('leaves out an item that is no longer in the vault list', () => {
    const { active } = findingsOf([entry(99, [{ check: 'weak', score: 0, dismissed: false }])], FOUND, [], true);
    expect(active).toEqual([]);
  });
});

describe('byItem', () => {
  test('gives one row per item, breach first, then the largest reuse group, then Weak before Fair', () => {
    const { active } = findingsOf(
      [
        entry(2, [{ check: 'weak', score: 2, dismissed: false }]),
        entry(3, [{ check: 'reused', score: null, dismissed: false }], [4]),
        entry(
          1,
          [
            { check: 'breached', score: null, dismissed: false },
            { check: 'weak', score: 0, dismissed: false }
          ],
          []
        ),
        entry(4, [{ check: 'reused', score: null, dismissed: false }], [3]),
        entry(5, [{ check: 'weak', score: 0, dismissed: false }])
      ],
      FOUND,
      [],
      true
    );
    const grouped = byItem(active);
    expect(grouped.map(group => group[0].subject.title)).toEqual([
      'Shop Example',
      'Example Works SSO',
      'Git Forge',
      'Streaming Example',
      'NAS admin'
    ]);
    expect(grouped[0].map(finding => finding.check)).toEqual(['breached', 'weak']);
  });
});

describe('reuseGroups', () => {
  test('groups by the shared password, largest first, and counts the dismissed ones', () => {
    const { active, dismissed } = findingsOf(
      [
        entry(1, [{ check: 'reused', score: null, dismissed: false }], [5]),
        entry(5, [{ check: 'reused', score: null, dismissed: false }], [1]),
        entry(3, [{ check: 'reused', score: null, dismissed: false }], [2, 4]),
        entry(4, [{ check: 'reused', score: null, dismissed: false }], [2, 3]),
        entry(2, [{ check: 'reused', score: null, dismissed: true }], [3, 4])
      ],
      FOUND,
      [],
      true
    );
    const groups = reuseGroups(
      active,
      dismissed.filter(finding => finding.check === 'reused')
    );
    expect(groups.map(group => [group.size, group.hidden, group.shown.length])).toEqual([
      [3, 1, 2],
      [2, 0, 2]
    ]);
    expect(groups[0].shown.map(finding => finding.subject.title)).toEqual(['Example Works SSO', 'Git Forge']);
  });
});
