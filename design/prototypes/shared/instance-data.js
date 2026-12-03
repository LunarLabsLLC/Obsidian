(() => {
  const works = ORG.members.filter(member => member.status !== 'invited').map((member, index) => ({
    id: member.id, email: member.email, orgs: ['Example Works'], admin: Boolean(member.you), status: member.status, mfa: member.mfa,
    devices: member.devices, seen: member.seen, seenText: member.seenText, created: member.joined, used: [412, 88, 240, 35, 12, 760, 54, 9, 1310, 21, 143, 610, 77, 5][index], quota: index === 8 ? 2048 : 1024
  }));
  const person = (id, email, orgs, mfa, devices, seen, seenText, created, used, extra = {}) => ({ id, email, orgs, admin: false, status: 'active', mfa, devices, seen, seenText, created, used, quota: 1024, ...extra });
  const clinic = ['reception', 'dr.adeyemi', 'dr.lindqvist', 'nurse.station', 'billing', 'lab', 'pharmacy', 'it', 'records'].map((name, index) => person(
    'clinic-' + index, `${name}@harborclinic.example`, ['Harbor Clinic'], index % 3 === 1 ? [] : [['Security key'], ['Authenticator app'], ['Passkey']][index % 3],
    [['Windows', index === 5 ? '1.3.8' : '1.4.2', 'today']], 0.2 + index / 10, 'Today', '9 Sep 2026', [64, 12, 8, 30, 220, 15, 41, 96, 505][index]));
  const others = [
    person('ops', 'ops@example.org', [], [], [['Linux', '1.4.2', 'today'], ['CLI', '1.4.2', 'today']], 0.05, '40 min ago', '4 Feb 2025', 3, { admin: true }),
    person('okoye-1', 'r.okoye@example.net', ['Okoye Family'], ['Passkey'], [['macOS', '1.4.2', 'today'], ['iOS', '1.4.2', 'today']], 0.3, 'Today', '21 Jun 2026', 980),
    person('okoye-2', 'n.okoye@example.net', ['Okoye Family'], [], [['Android', '1.4.1', '3 days ago']], 3, '3 days ago', '21 Jun 2026', 150),
    person('okoye-3', 'grandma.okoye@example.net', ['Okoye Family'], [], [['iPadOS', '1.4.2', '12 days ago']], 12, '12 days ago', '2 Jul 2026', 4),
    person('nightowl', 'nightowl', [], ['Security key'], [['Linux', '1.4.2', 'yesterday'], ['CLI', '1.4.2', 'yesterday'], ['Firefox extension', '1.4.2', 'yesterday']], 1, 'Yesterday', '30 Mar 2026', 1890, { quota: 4096, noEmail: true }),
    person('solo-1', 'p.jansen@example.net', [], ['Authenticator app'], [['Windows', '1.4.2', '6 days ago']], 6, '6 days ago', '14 Aug 2026', 26),
    person('solo-2', 'old.account@example.net', [], [], [['Android', '1.2.4', '7 Jul']], 148, '148 days ago', '11 Apr 2025', 2)
  ];

  window.INSTANCE = {
    host: 'vault.example.org', version: '1.4.2', latest: '1.4.3', build: '9f3c2ab', built: '18 Nov 2026', schema: 31,
    signup: 'invite', maintenance: false, updateCheck: false, retention: '2 years',
    backup: { last: '1 Dec 2026, 14:02', age: '26 hours ago', failed: 'no space left on device while writing to /backups/' },
    breach: { mode: 'default', mirror: 'https://breach.example.org/range/' },
    minimum: { twoStep: 'off', methods: 'any' },
    accounts: [...works, ...clinic, ...others],
    orgs: [
      { id: 'works', name: 'Example Works', members: 14, owners: 1, sso: 'Example IdP', created: '4 Feb 2025', used: 3776 },
      { id: 'clinic', name: 'Harbor Clinic', members: 9, owners: 2, sso: null, created: '9 Sep 2026', used: 991 },
      { id: 'okoye', name: 'Okoye Family', members: 3, owners: 1, sso: null, created: '21 Jun 2026', used: 1134 }
    ],
    invites: [
      { id: 'i1', email: 'new.hire@harborclinic.example', by: 'ops@example.org', sent: '1 Dec, 09:14', expires: '8 Dec', mailed: true },
      { id: 'i2', email: 'Link only, no address', by: 'mara.demo@example.com', sent: '30 Nov, 18:40', expires: '7 Dec', mailed: false }
    ],
    smtp: { host: 'smtp.example.net', port: '587', username: 'obsidian@example.net', from: 'Obsidian <vault@example.org>', tls: true, passwordSet: true, passwordChanged: 'replaced 14 Oct 2026', waiting: 3, oldest: '48 min', error: 'Connection to smtp.example.net:587 timed out', errorAt: '15:12' },
    oidc: { name: 'Example IdP', issuer: 'https://id.example.com/realms/works', client: 'obsidian-vault', secretSet: true, secretChanged: 'replaced 2 Sep 2026', redirect: 'https://vault.example.org/v1/auth/sso/callback', last: 'Today, 15:31', orgs: ['Example Works'] },
    limits: [
      { id: 'login-account', name: 'Sign-in attempts per account', limit: 5, window: '15 minutes', refused: 14 },
      { id: 'login-network', name: 'Sign-in attempts per network', limit: 30, window: '15 minutes', refused: 2 },
      { id: 'register', name: 'New accounts per network', limit: 3, window: '1 hour', refused: 0 },
      { id: 'share-view', name: 'Share link views per network', limit: 60, window: '1 minute', refused: 0 },
      { id: 'api', name: 'Requests per device', limit: 600, window: '1 minute', refused: 1 },
      { id: 'admin', name: 'Admin console sign-in attempts', limit: 5, window: '15 minutes', refused: 0 }
    ],
    blocked: [
      { id: 'b1', what: 'Network 203.0.113.0/24', rule: 'Sign-in attempts per network', until: '16:07' },
      { id: 'b2', what: 'One account', rule: 'Sign-in attempts per account', until: '16:11' }
    ],
    jobs: [
      { id: 'outbox', name: 'Mail delivery', every: 'Every minute', last: '15:59', result: 'failed', detail: 'Connection to smtp.example.net:587 timed out. 3 messages waiting.', next: '16:00' },
      { id: 'holds', name: 'Recovery hold releases', every: 'Every 5 minutes', last: '15:55', result: 'ok', detail: '1 hold waiting, none due', next: '16:00' },
      { id: 'expiry', name: 'Expired invitations and share links', every: 'Hourly', last: '15:00', result: 'ok', detail: '2 share links and 1 invitation closed', next: '16:00' },
      { id: 'checkpoint', name: 'Audit ledger checkpoint', every: 'Hourly', last: '15:00', result: 'ok', detail: 'Checkpoint signed', next: '16:00' },
      { id: 'tombstones', name: 'Deleted-record cleanup', every: 'Daily, 03:00', last: 'Today, 03:00', result: 'ok', detail: '212 records older than 90 days removed', next: 'Tomorrow, 03:00' },
      { id: 'retention', name: 'Audit retention', every: 'Daily, 03:30', last: 'Today, 03:30', result: 'ok', detail: 'Nothing past retention', next: 'Tomorrow, 03:30' },
      { id: 'orphans', name: 'Unreferenced attachment sweep', every: 'Weekly, Sunday 04:00', last: '29 Nov, 04:00', result: 'ok', detail: '14 objects, 96 MB freed', next: '6 Dec, 04:00' },
      { id: 'updates', name: 'Update check', every: 'Off', last: 'Never', result: 'off', detail: 'This server does not contact Scala Studios unless you turn it on.', next: 'Not scheduled' }
    ],
    sessions: [
      { id: 's1', who: 'mara.demo@example.com', started: 'Today, 15:36', network: '198.51.100.0/24', device: 'Browser on Linux', step: 'Security key', you: true },
      { id: 's2', who: 'mara.demo@example.com', started: 'Yesterday, 18:02', network: '203.0.113.0/24', device: 'Browser on macOS', step: 'Authenticator app' }
    ],
    logs: [
      ['15:59:58', 'error', 'job', 'mail delivery', '—', '10002', 'connect timeout smtp.example.net:587, 3 queued, recipient [redacted]'],
      ['15:59:41', 'info', 'POST', '/v1/vaults/:vault/commits', '201', '14', 'commit accepted'],
      ['15:59:40', 'info', 'GET', '/v1/heads', '200', '3', ''],
      ['15:58:12', 'warn', 'POST', '/v1/auth/opaque/login/finish', '429', '1', 'rate limit: sign-in per network, 203.0.113.0/24'],
      ['15:58:11', 'warn', 'POST', '/v1/auth/opaque/login/finish', '401', '38', 'sign-in refused'],
      ['15:57:03', 'info', 'POST', '/v1/auth/sso/callback', '200', '61', 'provider Example IdP, subject [redacted]'],
      ['15:56:47', 'info', 'PUT', '/v1/vaults/:vault/snapshot', '200', '212', 'snapshot stored, 4.1 MB padded'],
      ['15:55:00', 'info', 'job', 'recovery hold releases', '—', '9', '1 waiting, 0 released'],
      ['15:54:19', 'warn', 'POST', '/v1/vaults/:vault/commits', '409', '6', 'stale head, client told to pull first'],
      ['15:53:02', 'info', 'POST', '/v1/mailboxes', '201', '8', 'pairing message stored'],
      ['15:52:44', 'info', 'GET', '/v1/directory/:account', '200', '4', ''],
      ['15:51:30', 'info', 'POST', '/admin/accounts/:account/suspend', '200', '11', 'by admin [redacted]']
    ]
  };
})();
