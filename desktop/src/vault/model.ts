import type { Detail, ItemSummary, Opened, Version } from '../api';

export interface ItemType {
  label: string;
  icon: string;
  color: string;
  group: 'Everyday' | 'Developer' | 'Records';
  fields: [string, string][];
  creatable: boolean;
}

const NOTE: [string, string] = ['note', 'multiline'];

export const TYPES: Record<string, ItemType> = {
  login: {
    label: 'Login',
    icon: 'item.login',
    color: 'blue',
    group: 'Everyday',
    creatable: true,
    fields: [['email', 'email'], ['username', 'text'], ['password', 'hidden'], ['url', 'url'], ['totp', 'totp'], NOTE]
  },
  password: {
    label: 'Password',
    icon: 'field.password',
    color: 'blue',
    group: 'Everyday',
    creatable: true,
    fields: [['password', 'hidden'], NOTE]
  },
  note: { label: 'Secure note', icon: 'item.note', color: 'amber', group: 'Everyday', creatable: true, fields: [NOTE] },
  card: {
    label: 'Card',
    icon: 'item.card',
    color: 'green',
    group: 'Everyday',
    creatable: true,
    fields: [
      ['cardholder', 'text'],
      ['number', 'hidden'],
      ['expiry', 'text'],
      ['security-code', 'hidden'],
      ['pin', 'hidden'],
      NOTE
    ]
  },
  identity: {
    label: 'Identity',
    icon: 'item.identity',
    color: 'teal',
    group: 'Everyday',
    creatable: true,
    fields: [
      ['full-name', 'text'],
      ['email', 'email'],
      ['phone', 'phone'],
      ['address', 'multiline'],
      ['birth-date', 'date'],
      NOTE
    ]
  },
  wifi: {
    label: 'Wi-Fi',
    icon: 'item.wifi',
    color: 'blue',
    group: 'Everyday',
    creatable: true,
    fields: [['ssid', 'text'], ['password', 'hidden'], ['security', 'text'], NOTE]
  },
  alias: {
    label: 'Email alias',
    icon: 'field.email',
    color: 'violet',
    group: 'Everyday',
    creatable: false,
    fields: [['alias', 'email'], ['forwards-to', 'email'], NOTE]
  },
  passkey: {
    label: 'Passkey',
    icon: 'item.passkey',
    color: 'violet',
    group: 'Everyday',
    creatable: false,
    fields: [['relying-party', 'text'], ['username', 'text'], NOTE]
  },
  document: {
    label: 'Document',
    icon: 'item.document',
    color: 'green',
    group: 'Everyday',
    creatable: false,
    fields: [NOTE]
  },
  'ssh-key': {
    label: 'SSH key',
    icon: 'item.ssh-key',
    color: 'neutral',
    group: 'Developer',
    creatable: true,
    fields: [
      ['private-key', 'hidden'],
      ['public-key', 'multiline'],
      ['passphrase', 'hidden'],
      ['fingerprint', 'text'],
      NOTE
    ]
  },
  'api-credential': {
    label: 'API credential',
    icon: 'item.api-credential',
    color: 'neutral',
    group: 'Developer',
    creatable: true,
    fields: [['key-id', 'text'], ['secret', 'hidden'], ['url', 'url'], ['expires', 'date'], NOTE]
  },
  database: {
    label: 'Database',
    icon: 'item.database',
    color: 'blue',
    group: 'Developer',
    creatable: true,
    fields: [
      ['type', 'text'],
      ['host', 'text'],
      ['port', 'number'],
      ['database', 'text'],
      ['username', 'text'],
      ['password', 'hidden'],
      NOTE
    ]
  },
  server: {
    label: 'Server',
    icon: 'item.server',
    color: 'neutral',
    group: 'Developer',
    creatable: true,
    fields: [
      ['host', 'text'],
      ['port', 'number'],
      ['username', 'text'],
      ['password', 'hidden'],
      ['private-key', 'hidden'],
      NOTE
    ]
  },
  'env-file': {
    label: '.env file',
    icon: 'item.env',
    color: 'red',
    group: 'Developer',
    creatable: true,
    fields: [['contents', 'hidden'], NOTE]
  },
  certificate: {
    label: 'Certificate',
    icon: 'item.certificate',
    color: 'pink',
    group: 'Developer',
    creatable: true,
    fields: [
      ['certificate', 'multiline'],
      ['private-key', 'hidden'],
      ['passphrase', 'hidden'],
      ['expires', 'date'],
      NOTE
    ]
  },
  license: {
    label: 'Software licence',
    icon: 'item.licence',
    color: 'violet',
    group: 'Records',
    creatable: true,
    fields: [
      ['product', 'text'],
      ['license-key', 'hidden'],
      ['licensee', 'text'],
      ['email', 'email'],
      ['expires', 'date'],
      NOTE
    ]
  },
  'recovery-codes': {
    label: 'Recovery codes',
    icon: 'item.recovery-codes',
    color: 'red',
    group: 'Records',
    creatable: true,
    fields: [['service', 'text'], ['codes', 'hidden'], NOTE]
  },
  'crypto-wallet': {
    label: 'Crypto recovery phrase',
    icon: 'item.crypto-phrase',
    color: 'amber',
    group: 'Records',
    creatable: true,
    fields: [['wallet', 'text'], ['recovery-phrase', 'hidden'], ['passphrase', 'hidden'], ['address', 'text'], NOTE]
  },
  custom: { label: 'Custom item', icon: 'item.custom', color: 'teal', group: 'Records', creatable: false, fields: [] }
};

const LABELS: Record<string, string> = {
  email: 'Email',
  username: 'Username',
  password: 'Password',
  url: 'Website',
  totp: 'One-time code',
  note: 'Notes',
  cardholder: 'Cardholder',
  number: 'Card number',
  expiry: 'Expiry',
  'security-code': 'Security code',
  pin: 'PIN',
  'full-name': 'Full name',
  phone: 'Phone',
  address: 'Address',
  'birth-date': 'Date of birth',
  alias: 'Alias',
  'forwards-to': 'Forwards to',
  'relying-party': 'Website',
  'user-handle': 'User handle',
  'credential-id': 'Credential ID',
  'private-key': 'Private key',
  'public-key': 'Public key',
  passphrase: 'Passphrase',
  fingerprint: 'Fingerprint',
  'key-id': 'Key ID',
  secret: 'Secret',
  expires: 'Expires',
  type: 'Type',
  host: 'Host',
  port: 'Port',
  database: 'Database',
  product: 'Product',
  'license-key': 'Licence key',
  licensee: 'Licensed to',
  ssid: 'Network name',
  security: 'Security',
  'hidden-network': 'Hidden network',
  service: 'For',
  codes: 'Codes',
  wallet: 'Wallet',
  'recovery-phrase': 'Recovery phrase',
  certificate: 'Certificate',
  contents: 'Contents',
  file: 'File'
};

export const CUSTOM_KINDS: [string, string, string][] = [
  ['text', 'Text', 'field.text'],
  ['hidden', 'Hidden', 'field.hidden'],
  ['url', 'URL', 'field.url'],
  ['email', 'Email', 'field.email'],
  ['phone', 'Phone', 'field.phone'],
  ['date', 'Date', 'field.date']
];

export function typeOf(kind: string): ItemType {
  return (
    TYPES[kind] ?? {
      label: kind.replace(/-/g, ' ').replace(/^./, letter => letter.toUpperCase()),
      icon: 'item.custom',
      color: 'teal',
      group: 'Records',
      creatable: false,
      fields: []
    }
  );
}

export function isTemplateField(kind: string, name: string) {
  return typeOf(kind).fields.some(([field]) => field === name);
}

export function fieldLabel(kind: string, name: string) {
  if (!isTemplateField(kind, name)) return name;
  if (kind === 'login' && name === 'email') return 'Email';
  return LABELS[name] ?? name;
}

export function userLabel(field: string) {
  return field === 'email' ? 'Email' : 'Username';
}

export function openedFrom(detail: Detail): Opened {
  return { title: detail.title, fields: detail.fields.map(({ id, name }) => ({ id, name })) };
}

export function fieldKey(detail: Detail, { id, name }: { id: string; name: string }) {
  return detail.fields.filter(field => field.name === name).length > 1 ? id : name;
}

export function editedValue(value: string | null, opened: string | null) {
  return value === opened ? null : value;
}

export function versionText(kind: string, version: Version) {
  if (version.created) return 'Created';
  const parts = [
    ...(version.title ? ['Title changed'] : []),
    ...version.fields.map(change => `${fieldLabel(kind, change.name)} ${change.change}`)
  ];
  if (!parts.length) return 'Edited';
  return [parts[0], ...parts.slice(1).map(lowerType)].join(', ');
}

export function article(word: string) {
  return `${/^[aeiou.]/i.test(word) && !/^ssh/i.test(word) ? 'an' : 'a'} ${word}`;
}

export function onWindows() {
  return /Win/.test(navigator.userAgent);
}

export function lowerType(label: string) {
  return label.replace(/^[A-Z](?=[a-z])/, letter => letter.toLowerCase());
}

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

export function formatDate(seconds: number, withTime = true) {
  const d = new Date(seconds * 1000);
  const date = `${d.getDate()} ${MONTHS[d.getMonth()]} ${d.getFullYear()}`;
  return withTime
    ? `${date}, ${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`
    : date;
}

export function recency(seconds: number, now = Date.now() / 1000) {
  const then = new Date(seconds * 1000);
  const today = new Date(now * 1000);
  const days = (now - seconds) / 86400;
  if (then.toDateString() === today.toDateString()) return 'Today';
  if (days < 7) return 'Last 7 days';
  if (days < 30) return 'Last 30 days';
  return then.getFullYear() === today.getFullYear() ? 'Earlier this year' : 'Older';
}

export function matches(item: ItemSummary, query: string) {
  const q = query.trim().toLowerCase();
  return (
    !q ||
    [item.title, item.sub, item.host ?? '', typeOf(item.kind).label, ...item.tags].some(text =>
      text.toLowerCase().includes(q)
    )
  );
}

const VAULT_COLORS = ['blue', 'violet', 'teal', 'green', 'amber', 'orange', 'pink', 'red'];

export function vaultColor(id: string) {
  let sum = 0;
  for (const ch of id) sum = (sum * 31 + ch.charCodeAt(0)) >>> 0;
  return VAULT_COLORS[sum % VAULT_COLORS.length];
}

export function initials(text: string) {
  const name = text.split('@')[0];
  const parts = name.split(/[.\-_\s]+/).filter(Boolean);
  const first = (part = '') => [...part][0] ?? '';
  return ((first(parts[0]) || '?') + first(parts[1])).toUpperCase();
}
