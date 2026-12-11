import type { ItemSummary, SecurityCheck, SecurityEntry, VaultView } from '../api';
import type { StatusKind } from '../kit/visual';

export type Category = 'attention' | 'breached' | 'reused' | 'weak' | 'hidden';

export const CATEGORIES: { id: Category; label: string; icon: string; why?: string }[] = [
  { id: 'attention', label: 'Needs attention', icon: 'nav.attention' },
  {
    id: 'breached',
    label: 'Found in a breach',
    icon: 'finding.breached',
    why: 'A password in a list of leaked passwords is known to attackers, whichever account it leaked from. It does not mean this account was broken into.'
  },
  {
    id: 'reused',
    label: 'Reused passwords',
    icon: 'finding.reused',
    why: 'Compared on this device. A reused password means one leak opens several accounts.'
  },
  {
    id: 'weak',
    label: 'Weak passwords',
    icon: 'finding.weak',
    why: 'Worked out on this device from how predictable each password is, the same measure the strength meter uses. Passwords it rates Weak or Fair are listed.'
  },
  {
    id: 'hidden',
    label: 'Dismissed',
    icon: 'action.mute',
    why: 'Findings you chose not to see. A dismissed password finding comes back when that password changes, and you can bring any of them back here.'
  }
];

export interface Subject {
  handle: number;
  kind: string;
  title: string;
  sub: string;
  host: string | null;
  vaultName: string;
}

export interface Finding {
  subject: Subject;
  check: SecurityCheck;
  score: number | null;
  dismissed: boolean;
  peers: number[];
}

export function plural(count: number, one: string, many = `${one}s`) {
  return `${count} ${count === 1 ? one : many}`;
}

export function subjects(items: ItemSummary[], vaults: VaultView[]) {
  const named = new Map(vaults.map(vault => [vault.id, vault.name]));
  return new Map<number, Subject>(
    items.map(item => [
      item.handle,
      {
        handle: item.handle,
        kind: item.kind,
        title: item.title,
        sub: item.sub,
        host: item.host,
        vaultName: named.get(item.vault) ?? ''
      }
    ])
  );
}

export function label(finding: Finding) {
  if (finding.check === 'breached') return 'In a breach list';
  if (finding.check === 'reused') return 'Reused';
  return (finding.score ?? 0) <= 1 ? 'Weak' : 'Fair';
}

export function severity(check: SecurityCheck): StatusKind {
  return check === 'breached' ? 'danger' : 'warning';
}

export function sentence(finding: Finding, titleOf: (handle: number) => string | undefined) {
  if (finding.check === 'breached') return 'The password is known. Change this one first.';
  if (finding.check === 'weak') {
    return (finding.score ?? 0) <= 1 ? 'Easy to guess.' : 'Could be guessed with enough tries.';
  }
  const names = finding.peers.map(titleOf).filter((name): name is string => Boolean(name));
  if (!names.length) return 'The same password is used in another item.';
  const [first, ...rest] = names;
  const listed = rest.length > 1 ? `${first} and ${plural(rest.length, 'other item')}` : [first, ...rest].join(' and ');
  return `Same password as ${listed}.`;
}

export function aside(finding: Finding) {
  return finding.subject.sub ? `${finding.subject.sub} · ${finding.subject.vaultName}` : finding.subject.vaultName;
}

function order(finding: Finding): [number, number] {
  if (finding.check === 'breached') return [0, 0];
  if (finding.check === 'reused') return [1, -(finding.peers.length + 1)];
  return [2, Math.max(finding.score ?? 0, 1)];
}

export function worstFirst(findings: Finding[]) {
  return [...findings].sort((a, b) => {
    const [left, leftTie] = order(a);
    const [right, rightTie] = order(b);
    return left - right || leftTie - rightTie || a.subject.title.localeCompare(b.subject.title);
  });
}

export function byItem(findings: Finding[]) {
  const groups = new Map<number, Finding[]>();
  for (const finding of worstFirst(findings)) {
    const kept = groups.get(finding.subject.handle);
    if (kept) kept.push(finding);
    else groups.set(finding.subject.handle, [finding]);
  }
  return [...groups.values()];
}

export function reuseGroups(findings: Finding[], dismissed: Finding[]) {
  const key = (finding: Finding) => [finding.subject.handle, ...finding.peers].sort((a, b) => a - b).join(',');
  const groups = new Map<string, { shown: Finding[]; size: number; hidden: number }>();
  for (const finding of findings) {
    const id = key(finding);
    const group = groups.get(id) ?? { shown: [], size: finding.peers.length + 1, hidden: 0 };
    group.shown.push(finding);
    groups.set(id, group);
  }
  for (const finding of dismissed) {
    const group = groups.get(key(finding));
    if (group) group.hidden += 1;
  }
  return [...groups.values()]
    .map(group => ({ ...group, shown: group.shown.sort((a, b) => a.subject.title.localeCompare(b.subject.title)) }))
    .sort((a, b) => b.size - a.size || a.shown[0].subject.title.localeCompare(b.shown[0].subject.title));
}

export function findingsOf(
  entries: SecurityEntry[],
  found: Map<number, Subject>,
  breached: number[]
): { active: Finding[]; dismissed: Finding[] } {
  const active: Finding[] = [];
  const dismissed: Finding[] = [];
  const add = (finding: Finding) => (finding.dismissed ? dismissed : active).push(finding);
  const seen = new Set<number>();
  for (const entry of entries) {
    const subject = found.get(entry.handle);
    if (!subject) continue;
    for (const finding of entry.findings) {
      if (finding.check === 'breached') seen.add(entry.handle);
      add({
        subject,
        check: finding.check,
        score: finding.score,
        dismissed: finding.dismissed,
        peers: entry.sharesPasswordWith
      });
    }
  }
  for (const handle of breached) {
    const subject = found.get(handle);
    if (!subject || seen.has(handle)) continue;
    add({ subject, check: 'breached', score: null, dismissed: false, peers: [] });
  }
  return { active, dismissed };
}
