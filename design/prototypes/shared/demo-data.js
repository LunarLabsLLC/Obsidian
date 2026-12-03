(() => {
  const types = {
    'login': { label: 'Login', icon: 'item.login', color: 'blue', group: 'Everyday' },
    'note': { label: 'Secure note', icon: 'item.note', color: 'amber', group: 'Everyday' },
    'card': { label: 'Card', icon: 'item.card', color: 'green', group: 'Everyday' },
    'identity': { label: 'Identity', icon: 'item.identity', color: 'teal', group: 'Everyday' },
    'passkey': { label: 'Passkey', icon: 'item.passkey', color: 'violet', group: 'Everyday' },
    'wifi': { label: 'Wi-Fi', icon: 'item.wifi', color: 'blue', group: 'Everyday' },
    'document': { label: 'Document', icon: 'item.document', color: 'green', group: 'Everyday' },
    'ssh-key': { label: 'SSH key', icon: 'item.ssh-key', color: 'orange', group: 'Developer' },
    'api-credential': { label: 'API credential', icon: 'item.api-credential', color: 'pink', group: 'Developer' },
    'database': { label: 'Database', icon: 'item.database', color: 'teal', group: 'Developer' },
    'server': { label: 'Server', icon: 'item.server', color: 'orange', group: 'Developer' },
    'env': { label: '.env file', icon: 'item.env', color: 'red', group: 'Developer' },
    'certificate': { label: 'Certificate', icon: 'item.certificate', color: 'pink', group: 'Developer' },
    'licence': { label: 'Software licence', icon: 'item.licence', color: 'violet', group: 'Records' },
    'recovery-codes': { label: 'Recovery codes', icon: 'item.recovery-codes', color: 'red', group: 'Records' },
    'crypto-phrase': { label: 'Crypto recovery phrase', icon: 'item.crypto-phrase', color: 'amber', group: 'Records' }
  };

  const templates = {
    'note': [['Note', 'note']],
    'card': [['Cardholder', 'text'], ['Card number', 'hidden'], ['Expiry', 'date'], ['Security code', 'hidden'], ['PIN', 'hidden']],
    'identity': [['Full name', 'text'], ['Email', 'email'], ['Phone', 'phone'], ['Date of birth', 'date'], ['Address', 'text'], ['Document number', 'hidden']],
    'passkey': [['Website', 'url'], ['Username', 'text']],
    'wifi': [['Network name', 'text'], ['Password', 'hidden'], ['Security', 'text']],
    'document': [['File', 'file'], ['Issued', 'date'], ['Expires', 'date']],
    'ssh-key': [['Private key', 'file'], ['Public key', 'text'], ['Fingerprint', 'text'], ['Passphrase', 'hidden']],
    'api-credential': [['Key ID', 'text'], ['Secret', 'hidden'], ['Endpoint', 'url'], ['Expires', 'date']],
    'database': [['Host', 'text'], ['Port', 'text'], ['Database', 'text'], ['Username', 'text'], ['Password', 'hidden']],
    'server': [['Address', 'text'], ['Username', 'text'], ['Password', 'hidden'], ['Admin console', 'url']],
    'env': [['File', 'file'], ['Environment', 'text']],
    'certificate': [['Certificate', 'file'], ['Private key', 'file'], ['Expires', 'date']],
    'licence': [['Licence key', 'hidden'], ['Licensed to', 'text'], ['Version', 'text'], ['Purchased', 'date']],
    'recovery-codes': [['Codes', 'hidden'], ['For', 'reference']],
    'crypto-phrase': [['Recovery phrase', 'hidden'], ['Wallet', 'text']]
  };

  const fieldTypes = [
    ['text', 'Text', 'field.text'], ['hidden', 'Hidden', 'field.hidden'], ['url', 'URL', 'field.url'], ['email', 'Email', 'field.email'],
    ['phone', 'Phone', 'field.phone'], ['date', 'Date', 'field.date'], ['totp', 'One-time code', 'field.totp'], ['file', 'File', 'field.file'],
    ['reference', 'Reference to another item', 'field.reference']
  ];

  const vaults = [
    { id: 'personal', name: 'Personal', icon: 'vault.home', color: 'blue' },
    { id: 'work', name: 'Example Works', icon: 'vault.work', color: 'violet', shared: 6 },
    { id: 'family', name: 'Household', icon: 'vault.family', color: 'green', shared: 3 },
    { id: 'homelab', name: 'Homelab', icon: 'vault.servers', color: 'orange' },
    { id: 'travel', name: 'Travel', icon: 'vault.travel', color: 'teal' }
  ];

  const login = (user, password, strength, site, extra = [], totp) => [
    { fields: [
      { label: user.includes('@') ? 'Email' : 'Username', type: 'text', value: user, copyAs: 'Username' },
      { label: 'Password', type: 'secret', value: password, strength },
      totp && { label: 'One-time code', type: 'totp', value: totp },
      { label: 'Website', type: 'url', value: site }
    ].filter(Boolean) },
    ...extra
  ];

  const items = [
    { id: 'mail', type: 'login', title: 'Example Mail', sub: 'mara.demo@example.com', host: 'mail.example.com', vault: 'personal', fav: true, modified: '2026-12-02T09:14', created: '2024-03-11T18:02', versions: 4, tags: ['email'],
      sections: login('mara.demo@example.com', 'Example-Only-Password-01', 4, 'https://mail.example.com/login', [
        { title: 'More', fields: [{ label: 'Recovery email', type: 'email', value: 'mara.backup@example.net' }, { label: 'Security answer', type: 'secret', value: 'sample-answer-only' }] },
        { fields: [{ label: 'Note', type: 'note', value: 'Sample item for the design prototype. Nothing here is a real account.' }] }
      ], 1) },
    { id: 'mail-work', type: 'login', title: 'Example Mail (work)', sub: 'mara@exampleworks.example', host: 'mail.example.com', match: 'exact', vault: 'work', modified: '2026-12-02T08:52', created: '2025-01-20T10:02', versions: 2, tags: ['email'],
      sections: login('mara@exampleworks.example', 'Example-Only-Password-09', 4, 'https://mail.example.com/login', [], 6) },
    { id: 'forge', type: 'login', title: 'Git Forge', sub: 'mara-demo', host: 'git.example.org', vault: 'work', modified: '2026-12-02T08:40', created: '2025-01-20T10:11', versions: 2, tags: ['servers'],
      sections: login('mara-demo', 'Example-Only-Password-02', 4, 'https://git.example.org', [], 2) },
    { id: 'shop', type: 'login', title: 'Shop Example', sub: 'mara.demo@example.com', host: 'shop.example.net', vault: 'personal', modified: '2026-12-01T19:22', created: '2023-08-02T12:00', versions: 1, status: ['warning', 'Weak password'],
      sections: login('mara.demo@example.com', 'sample123', 1, 'https://shop.example.net/account') },
    { id: 'bank', type: 'login', title: 'Example Bank', sub: '4471-demo', host: 'examplebank.example', vault: 'personal', fav: true, attachments: 1, modified: '2026-11-30T07:55', created: '2022-05-14T09:30', versions: 6, tags: ['finance'],
      sections: login('4471-demo', 'Example-Only-Password-03', 4, 'https://examplebank.example', [
        { title: 'More', fields: [{ label: 'Customer number', type: 'text', value: '0000 4471 0000' }, { label: 'Telephone PIN', type: 'secret', value: '0000' }, { label: 'Statement', type: 'file', value: 'sample-statement.pdf', meta: '84 KB' }] }
      ], 3) },
    { id: 'sso', type: 'login', title: 'Example Works SSO', sub: 'mara.demo@example.com', host: 'sso.exampleworks.example', vault: 'work', modified: '2026-11-29T11:03', created: '2025-01-20T09:58', versions: 3,
      sections: login('mara.demo@example.com', 'Example-Only-Password-04', 4, 'https://sso.exampleworks.example', [], 4) },
    { id: 'db', type: 'database', title: 'Staging database', sub: 'db.staging.example.org', vault: 'work', attachments: 1, modified: '2026-11-28T16:45', created: '2025-06-01T14:00', versions: 5, tags: ['servers'],
      sections: [{ fields: [{ label: 'Host', type: 'code', value: 'db.staging.example.org' }, { label: 'Port', type: 'code', value: '5432' }, { label: 'Database', type: 'code', value: 'app_staging' }, { label: 'Username', type: 'text', value: 'app_demo' }, { label: 'Password', type: 'secret', value: 'Example-Only-Password-05', strength: 4 }] }] },
    { id: 'deploy', type: 'ssh-key', title: 'Deploy key (build runner)', sub: 'ed25519 · runner@example.org', vault: 'work', modified: '2026-11-27T10:10', created: '2025-09-09T08:00', versions: 1, tags: ['servers'],
      sections: [{ fields: [{ label: 'Public key', type: 'code', value: 'ssh-ed25519 AAAA…sample runner@example.org' }, { label: 'Fingerprint', type: 'code', value: 'SHA256:sample0fingerprint0not0real' }, { label: 'Private key', type: 'file', value: 'id_ed25519', meta: '411 B' }] }] },
    { id: 'api', type: 'api-credential', title: 'Payments API (sandbox)', sub: 'key_sample_0000', vault: 'work', modified: '2026-11-26T15:30', created: '2025-11-02T13:12', versions: 2,
      sections: [{ fields: [{ label: 'Key ID', type: 'code', value: 'key_sample_0000' }, { label: 'Secret', type: 'secret', value: 'sample-secret-not-real' }, { label: 'Endpoint', type: 'url', value: 'https://api.sandbox.example.com/v1' }, { label: 'Expires', type: 'text', value: '31 Dec 2026' }] }] },
    { id: 'cert', type: 'certificate', title: 'TLS certificate *.example.org', sub: 'Expires 14 Dec 2026', vault: 'homelab', attachments: 2, modified: '2026-11-24T21:00', created: '2026-09-15T21:00', versions: 1, status: ['warning', 'Expires in 12 days'], tags: ['servers'],
      sections: [{ fields: [{ label: 'Certificate', type: 'file', value: 'wildcard.example.org.pem', meta: '3 KB' }, { label: 'Private key', type: 'file', value: 'wildcard.example.org.key', meta: '1 KB' }, { label: 'Expires', type: 'text', value: '14 Dec 2026' }] }] },
    { id: 'wifi', type: 'wifi', title: 'Home Wi-Fi', sub: 'example-home-5g', vault: 'family', modified: '2026-11-22T18:15', created: '2024-01-05T17:00', versions: 2,
      sections: [{ fields: [{ label: 'Network name', type: 'text', value: 'example-home-5g' }, { label: 'Password', type: 'secret', value: 'sample-wifi-passphrase', strength: 3 }, { label: 'Security', type: 'text', value: 'WPA3' }] }] },
    { id: 'tv', type: 'login', title: 'Streaming Example', sub: 'household@example.com', host: 'streaming.example', vault: 'family', modified: '2026-11-20T20:30', created: '2024-02-10T19:00', versions: 2, tags: ['streaming'],
      sections: login('household@example.com', 'Example-Only-Password-06', 3, 'https://streaming.example') },
    { id: 'card', type: 'card', title: 'Example Bank debit card', sub: 'Ending 0000', vault: 'personal', modified: '2026-11-18T14:02', created: '2025-03-03T10:00', versions: 1, tags: ['finance'],
      sections: [{ fields: [{ label: 'Cardholder', type: 'text', value: 'Mara Demo' }, { label: 'Card number', type: 'secret', value: '0000 0000 0000 0000' }, { label: 'Expiry', type: 'text', value: '12 / 29' }, { label: 'Security code', type: 'secret', value: '000' }] }] },
    { id: 'router', type: 'server', title: 'Homelab router', sub: '192.0.2.1', vault: 'homelab', modified: '2026-11-12T22:10', created: '2024-06-18T20:00', versions: 3, tags: ['servers'],
      sections: [{ fields: [{ label: 'Address', type: 'code', value: '192.0.2.1' }, { label: 'Username', type: 'text', value: 'admin' }, { label: 'Password', type: 'secret', value: 'Example-Only-Password-07', strength: 4 }, { label: 'Admin console', type: 'url', value: 'https://192.0.2.1:8443' }] }] },
    { id: 'nas', type: 'login', title: 'NAS admin', sub: 'mara', host: 'nas.home.example', vault: 'homelab', modified: '2026-11-08T12:00', created: '2024-06-18T20:30', versions: 2, tags: ['servers'],
      sections: login('mara', 'Example-Only-Password-08', 4, 'https://nas.home.example', [], 5) },
    { id: 'passkey', type: 'passkey', title: 'Example ID', sub: 'mara.demo@example.com', vault: 'personal', modified: '2026-11-03T09:00', created: '2026-11-03T09:00', versions: 1,
      sections: [{ fields: [{ label: 'Website', type: 'url', value: 'https://id.example.com' }, { label: 'Username', type: 'text', value: 'mara.demo@example.com' }, { label: 'Created on', type: 'text', value: 'Laptop (Linux), 3 Nov 2026' }] }] },
    { id: 'env', type: 'env', title: 'api.env (staging)', sub: '12 variables', vault: 'work', attachments: 1, modified: '2026-10-29T17:20', created: '2025-06-01T14:10', versions: 9,
      sections: [{ fields: [{ label: 'File', type: 'file', value: 'api.staging.env', meta: '612 B' }, { label: 'Environment', type: 'text', value: 'staging' }] }] },
    { id: 'licence', type: 'licence', title: 'Design tool licence', sub: 'Example Works · 5 seats', vault: 'work', modified: '2026-10-11T10:00', created: '2025-10-11T10:00', versions: 1,
      sections: [{ fields: [{ label: 'Licence key', type: 'secret', value: 'SAMPLE-0000-0000-0000' }, { label: 'Licensed to', type: 'text', value: 'Example Works' }, { label: 'Purchased', type: 'text', value: '11 Oct 2025' }] }] },
    { id: 'codes', type: 'recovery-codes', title: 'Example Mail recovery codes', sub: '8 of 10 unused', vault: 'personal', modified: '2026-09-30T08:00', created: '2024-03-11T18:10', versions: 2, tags: ['email'],
      sections: [{ fields: [{ label: 'Codes', type: 'secret', value: '0000-0001 0000-0002 0000-0003 0000-0004' }, { label: 'For', type: 'reference', value: 'Example Mail' }] }] },
    { id: 'passport', type: 'document', title: 'Passport (sample)', sub: 'Expires 2031', vault: 'personal', attachments: 1, modified: '2026-08-14T13:00', created: '2024-08-14T13:00', versions: 1,
      sections: [{ fields: [{ label: 'File', type: 'file', value: 'passport-sample.pdf', meta: '1.2 MB' }, { label: 'Expires', type: 'text', value: '14 Aug 2031' }] }] },
    { id: 'note', type: 'note', title: 'Guest Wi-Fi instructions', sub: 'Network and house rules for visitors', vault: 'family', modified: '2026-07-02T11:00', created: '2025-07-02T11:00', versions: 3,
      sections: [{ fields: [{ label: 'Note', type: 'note', value: 'Guest network: example-guest.\nThe password is on the fridge card.\nThe printer only works on the main network.' }] }] },
    { id: 'identity', type: 'identity', title: 'Mara Demo', sub: 'Personal details', vault: 'personal', modified: '2026-05-20T10:00', created: '2024-03-11T18:30', versions: 2,
      sections: [{ fields: [{ label: 'Full name', type: 'text', value: 'Mara Demo' }, { label: 'Email', type: 'email', value: 'mara.demo@example.com' }, { label: 'Phone', type: 'text', value: '+00 000 555 0100' }, { label: 'Address', type: 'text', value: '1 Sample Street, Example City' }] }] },
    { id: 'wallet', type: 'crypto-phrase', title: 'Wallet phrase (sample)', sub: '12 words', vault: 'personal', modified: '2026-02-01T10:00', created: '2026-02-01T10:00', versions: 1, tags: ['finance'],
      sections: [{ fields: [{ label: 'Recovery phrase', type: 'secret', value: 'sample sample sample sample sample sample sample sample sample sample sample sample' }, { label: 'Wallet', type: 'text', value: 'Demo wallet' }] }] }
  ];

  const history = [
    { when: '2 Dec 2026, 09:14', what: 'Password changed', where: 'Laptop (Linux)', current: true },
    { when: '18 Aug 2026, 21:40', what: 'One-time code added', where: 'Phone (Android)' },
    { when: '2 Jan 2025, 08:05', what: 'Website added', where: 'Browser extension (Firefox)' },
    { when: '11 Mar 2024, 18:02', what: 'Created', where: 'Laptop (Linux)' }
  ];

  window.DEMO = {
    now: '2026-12-02T16:00',
    account: { name: 'Mara Demo', email: 'mara.demo@example.com', server: 'vault.example.org', initials: 'MD' },
    secretKey: 'S1-DEM0-N0TR-EA1K-EYEX-AMP1-E000-0000-0007',
    recoveryKey: 'DEM0-REC0-VERY-KEY0-N0TR-EA1E-XAMP-1E00-0000-0000-0000-0000-0000-0007',
    devices: [
      { name: 'Laptop (Linux)', icon: 'device.laptop', seen: 'This device' },
      { name: 'Phone (Android)', icon: 'device.phone', seen: 'Active today' },
      { name: 'Firefox extension', icon: 'device.extension', seen: 'Active yesterday' }
    ],
    types, templates, fieldTypes, vaults, items, history,
    tags: ['email', 'finance', 'servers', 'streaming'],
    trash: 2
  };
})();
