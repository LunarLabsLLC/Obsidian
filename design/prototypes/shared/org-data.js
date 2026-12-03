(() => {
  const members = [
    { id: 'mara', name: 'Mara Demo', email: 'mara.demo@example.com', role: 'owner', groups: ['leadership', 'engineering'], mfa: ['Security key', 'Authenticator app'], devices: [['macOS', '1.4.2', 'now'], ['Android', '1.4.2', 'today'], ['Firefox extension', '1.4.1', 'yesterday']], enrolled: null, status: 'active', seen: 0, seenText: 'Now', joined: '4 Feb 2025', you: true },
    { id: 'aiko', name: 'Aiko Tanaka', email: 'aiko.tanaka@example.com', role: 'admin', groups: ['engineering', 'security'], mfa: ['Passkey'], devices: [['macOS', '1.4.2', '12 min ago'], ['iOS', '1.4.2', 'today'], ['Chrome extension', '1.4.2', 'today'], ['Web vault', '1.4.2', '3 days ago']], enrolled: '3 Nov 2026', status: 'active', seen: 0.01, seenText: '12 min ago', joined: '4 Feb 2025' },
    { id: 'jonas', name: 'Jonas Weber', email: 'jonas.weber@example.com', role: 'member', groups: ['engineering'], mfa: ['Authenticator app'], devices: [['Linux', '1.4.2', '1 h ago'], ['Android', '1.4.0', 'yesterday']], enrolled: '5 Nov 2026', status: 'active', seen: 0.04, seenText: '1 h ago', joined: '11 Mar 2025' },
    { id: 'priya', name: 'Priya Nair', email: 'priya.nair@example.com', role: 'member', groups: ['finance'], mfa: ['Security key'], devices: [['Windows', '1.4.2', 'today'], ['iOS', '1.4.2', 'today']], enrolled: null, status: 'active', seen: 0.2, seenText: 'Today', joined: '2 Jun 2025' },
    { id: 'tomas', name: 'Tomás Silva', email: 'tomas.silva@example.com', role: 'member', groups: ['sales'], mfa: [], devices: [['Windows', '1.3.9', 'yesterday']], enrolled: null, status: 'active', seen: 1, seenText: 'Yesterday', joined: '19 Aug 2025' },
    { id: 'lena', name: 'Lena Fischer', email: 'lena.fischer@example.com', role: 'auditor', groups: ['finance', 'leadership'], mfa: ['Authenticator app'], devices: [['macOS', '1.4.2', '3 days ago'], ['iOS', '1.4.2', '3 days ago']], enrolled: null, status: 'active', seen: 3, seenText: '3 days ago', joined: '4 Feb 2025' },
    { id: 'omar', name: 'Omar Haddad', email: 'omar.haddad@example.com', role: 'helpdesk', groups: ['support'], mfa: ['Authenticator app'], devices: [['Windows', '1.4.2', 'today'], ['Android', '1.4.2', 'today'], ['Edge extension', '1.4.2', 'today']], enrolled: '3 Nov 2026', status: 'active', seen: 0.15, seenText: 'Today', joined: '7 Jan 2026' },
    { id: 'chloe', name: 'Chloe Martin', email: 'chloe.martin@example.com', role: 'member', groups: ['sales'], mfa: [], devices: [['macOS', '1.4.2', '2 days ago'], ['iOS', '1.4.1', '2 days ago']], enrolled: null, status: 'active', seen: 2, seenText: '2 days ago', joined: '19 Aug 2025' },
    { id: 'kwame', name: 'Kwame Mensah', email: 'kwame.mensah@example.com', role: 'recovery', groups: ['engineering'], mfa: ['Passkey'], devices: [['Linux', '1.4.2', 'today'], ['Android', '1.4.2', 'today'], ['Firefox extension', '1.4.2', 'today'], ['CLI', '1.4.2', 'today'], ['Linux', '1.4.2', '6 days ago']], enrolled: '9 Nov 2026', status: 'active', seen: 0.1, seenText: 'Today', joined: '11 Mar 2025' },
    { id: 'ines', name: 'Ines Castillo', email: 'ines.castillo@example.com', role: 'member', groups: ['support'], mfa: [], devices: [['Windows', '1.4.2', '9 days ago']], enrolled: null, status: 'active', seen: 9, seenText: '9 days ago', joined: '7 Jan 2026' },
    { id: 'noor', name: 'Noor Rahman', email: 'noor.rahman@example.com', role: 'member', groups: ['finance'], mfa: ['Security key'], devices: [['Windows', '1.4.1', '28 Nov'], ['Android', '1.4.1', '27 Nov']], enrolled: null, status: 'suspended', statusText: 'Suspended 28 Nov by Aiko Tanaka', seen: 4, seenText: '28 Nov', joined: '2 Jun 2025' },
    { id: 'felix', name: 'Felix Braun', email: 'felix.braun@example.com', role: 'member', groups: ['engineering'], mfa: ['Authenticator app'], devices: [['Linux', '1.3.7', '22 Oct'], ['Android', '1.3.7', '20 Oct']], enrolled: '4 Nov 2026', status: 'active', seen: 41, seenText: '41 days ago', joined: '11 Mar 2025' },
    { id: 'sofia', name: 'Sofia Rossi', email: 'sofia.rossi@example.com', role: 'recovery', groups: ['security'], mfa: ['Security key', 'Passkey'], devices: [['macOS', '1.4.2', 'today'], ['iOS', '1.4.2', 'today'], ['Safari extension', '1.4.2', 'today']], enrolled: null, status: 'active', seen: 0.12, seenText: 'Today', joined: '15 Sep 2025' },
    { id: 'dmitri', name: 'Dmitri Volkov', email: 'dmitri.volkov@example.com', role: 'member', groups: ['sales'], mfa: [], devices: [['Windows', '1.4.2', '5 days ago']], enrolled: null, status: 'active', seen: 5, seenText: '5 days ago', joined: '19 Aug 2025' },
    { id: 'hannah', name: 'hannah.lee@example.com', email: 'hannah.lee@example.com', role: 'member', groups: ['sales'], mfa: [], devices: [], enrolled: null, status: 'invited', statusText: 'Invited 30 Nov · expires 7 Dec', seen: 999, seenText: 'Never', expires: 5, invitedBy: 'Mara Demo' },
    { id: 'yusuf', name: 'yusuf.kaya@example.com', email: 'yusuf.kaya@example.com', role: 'member', groups: ['support'], mfa: [], devices: [], enrolled: null, status: 'invited', statusText: 'Invited 26 Nov · expires tomorrow', seen: 999, seenText: 'Never', expires: 1, invitedBy: 'Mara Demo' },
    { id: 'grace', name: 'grace.obi@example.com', email: 'grace.obi@example.com', role: 'auditor', groups: [], mfa: [], devices: [], enrolled: null, status: 'invited', statusText: 'Invited today · expires 9 Dec', seen: 999, seenText: 'Never', expires: 7, invitedBy: 'Mara Demo' }
  ];

  const roles = [
    { id: 'owner', name: 'Owner', kind: 'Built in', grants: ['member.invite', 'member.suspend', 'member.remove', 'member.role', 'group.manage', 'vault.create', 'vault.manage', 'policy.write', 'sso.link', 'audit.read', 'audit.export', 'role.manage'] },
    { id: 'admin', name: 'Admin', kind: 'Built in', grants: ['member.invite', 'member.suspend', 'member.remove', 'member.role', 'group.manage', 'vault.create', 'vault.manage', 'policy.write', 'audit.read', 'audit.export'] },
    { id: 'recovery', name: 'Recovery officer', kind: 'Built in', grants: ['recovery.perform', 'audit.read'] },
    { id: 'auditor', name: 'Auditor', kind: 'Built in', grants: ['audit.read', 'audit.export'] },
    { id: 'helpdesk', name: 'Helpdesk', kind: 'Custom', custom: true, grants: ['member.invite', 'member.suspend', 'audit.read'] },
    { id: 'member', name: 'Member', kind: 'Built in', grants: [], hidden: true }
  ];

  const permissions = [
    ['Members', [['member.invite', 'Invite members'], ['member.suspend', 'Suspend and reactivate members'], ['member.remove', 'Remove members'], ['member.role', 'Change a member\'s role']]],
    ['Groups and roles', [['group.manage', 'Create and edit groups'], ['role.manage', 'Create and edit roles']]],
    ['Vaults', [['vault.create', 'Create organization vaults'], ['vault.manage', 'Manage vaults and who can open them']]],
    ['Policies and sign-in', [['policy.write', 'Change and publish policies'], ['sso.link', 'Link a single sign-on provider']]],
    ['Recovery', [['recovery.perform', 'Start and approve organization recovery']]],
    ['Audit log', [['audit.read', 'Read the audit log'], ['audit.export', 'Export the audit log']]]
  ];

  const groups = [
    { id: 'engineering', name: 'Engineering', vaults: ['Engineering', 'Infrastructure'], changed: '14 Nov 2026' },
    { id: 'finance', name: 'Finance', vaults: ['Finance', 'Vendor portals'], changed: '2 Jun 2025' },
    { id: 'sales', name: 'Sales', vaults: ['Sales shared', 'Vendor portals'], changed: '19 Aug 2025' },
    { id: 'support', name: 'Support', vaults: ['Support desk'], changed: '7 Jan 2026' },
    { id: 'security', name: 'Security', vaults: ['Engineering'], changed: '28 Nov 2026' },
    { id: 'leadership', name: 'Leadership', vaults: ['Leadership', 'Finance'], changed: '4 Feb 2025' }
  ];

  const vaults = [
    { id: 'engineering', name: 'Engineering', icon: 'item.api-credential', color: 'orange', access: [['group', 'engineering', 'Edit'], ['group', 'security', 'View'], ['member', 'mara', 'Manage']], items: 148, rotation: null, mine: 'Manage', sharing: 'Organization only', exporting: 'Managers' },
    { id: 'infrastructure', name: 'Infrastructure', icon: 'vault.servers', color: 'teal', access: [['group', 'engineering', 'Edit'], ['member', 'aiko', 'Manage'], ['member', 'mara', 'Manage']], items: 61, rotation: null, mine: 'Manage', sharing: 'Organization only', exporting: 'Managers' },
    { id: 'finance', name: 'Finance', icon: 'vault.finance', color: 'green', access: [['group', 'finance', 'Edit'], ['group', 'leadership', 'View'], ['member', 'lena', 'Manage']], items: 37, rotation: [22, 37], mine: 'View', sharing: 'Organization only', exporting: 'Nobody' },
    { id: 'vendors', name: 'Vendor portals', icon: 'vault.shopping', color: 'amber', access: [['group', 'finance', 'Edit'], ['group', 'sales', 'View'], ['member', 'priya', 'Manage']], items: 24, rotation: [9, 24], mine: null, sharing: 'Organization only', exporting: 'Managers' },
    { id: 'sales', name: 'Sales shared', icon: 'vault.work', color: 'blue', access: [['group', 'sales', 'Edit'], ['member', 'chloe', 'Manage']], items: 53, rotation: null, mine: null, sharing: 'Organization only', exporting: 'Managers' },
    { id: 'support', name: 'Support desk', icon: 'vault.family', color: 'pink', access: [['group', 'support', 'Edit'], ['member', 'omar', 'Manage']], items: 29, rotation: null, mine: null, sharing: 'Share links allowed', exporting: 'Managers' },
    { id: 'leadership', name: 'Leadership', icon: 'vault.study', color: 'violet', access: [['group', 'leadership', 'Manage']], items: 12, rotation: null, mine: 'Manage', sharing: 'Organization only', exporting: 'Nobody' }
  ];

  const policies = [
    ['Sign-in', [
      { id: 'mfa', title: 'Require two-step sign-in', desc: 'Members without a second step are asked to set one up before they can sign in.', enforce: 'server', value: 'Required from 15 Dec 2026', note: '4 members have none yet', options: ['Not required', 'Required from 15 Dec 2026', 'Required now'], minimum: 'twoStep' },
      { id: 'mfa-methods', title: 'Allowed two-step methods', desc: 'Which second steps the server accepts for this organization.', enforce: 'server', value: 'Security key, passkey, authenticator app', options: ['Security key, passkey, authenticator app', 'Security key and passkey only'], minimum: 'methods' },
      { id: 'passkey', title: 'Passkey sign-in', desc: 'Lets members sign in to their account with a passkey. Opening the vault still needs a registered device or the master password with the Secret Key.', enforce: 'server', value: 'Allowed', options: ['Allowed', 'Not allowed'] },
      { id: 'session', title: 'Sign in again after', desc: 'How long a device may go without signing in to the server. A vault that is already unlocked stays unlocked until its lock timeout.', enforce: 'server', value: '30 days', options: ['7 days', '30 days', '90 days', 'Never'] },
      { id: 'devices', title: 'Adding a device', desc: 'How a member may register a new device with this organization.', enforce: 'server', value: 'Approval from a signed-in device, or password with Secret Key', options: ['Approval from a signed-in device, or password with Secret Key', 'Approval from a signed-in device only'] },
      { id: 'web', title: 'Turn off the web vault for members', desc: 'When this is on, the server refuses to register a browser for a member and refuses requests from browsers already registered. Installed apps and the browser extension keep working: the extension registers as its own kind of device, not as a browser.', enforce: 'server', value: 'Off: the web vault is allowed', options: ['Off: the web vault is allowed', 'On: the web vault is turned off'] }
    ]],
    ['Vault and passwords', [
      { id: 'master', title: 'Master password strength', desc: 'Checked by the app when a member sets or changes their master password. The server never receives it.', enforce: 'client', value: '14 characters, rated Strong', note: 'Obsidian\'s own minimum is 12 characters, rated Good', options: ['12 characters, rated Good', '14 characters, rated Strong', '16 characters, rated Strong'] },
      { id: 'lock', title: 'Lock after inactivity', desc: 'The longest a member\'s app stays unlocked while idle.', enforce: 'client', value: '15 minutes at most', options: ['5 minutes at most', '15 minutes at most', '1 hour at most', 'Member decides'] },
      { id: 'generator', title: 'Generated passwords', desc: 'The least the password generator may produce for items in organization vaults.', enforce: 'client', value: '20 characters, with digits and symbols', options: ['16 characters', '20 characters, with digits and symbols', '24 characters, with digits and symbols'] },
      { id: 'types', title: 'Allowed item types', desc: 'Item types members can create in organization vaults.', enforce: 'client', value: 'All 16 types', options: ['All 16 types', 'All except crypto recovery phrases'] }
    ]],
    ['Sharing and export', [
      { id: 'external', title: 'Sharing outside the organization', desc: 'The server refuses shares to people who are not members, and apps hide the option. A member can still copy a value by hand.', enforce: 'both', value: 'Not allowed', options: ['Not allowed', 'Allowed for vault managers', 'Allowed'] },
      { id: 'links', title: 'Share links', desc: 'Limits the server applies to every link. Someone who opened a link while it was valid keeps what they saw.', enforce: 'server', value: 'Expire within 7 days, 10 views at most', options: ['Not allowed', 'Expire within 7 days, 10 views at most', 'Expire within 30 days, 100 views at most'] },
      { id: 'export', title: 'Exporting organization vaults', desc: 'Who is offered an export in the app. Anyone who can read an item can still copy it.', enforce: 'client', value: 'Vault managers only', options: ['Nobody', 'Vault managers only', 'Any member'] }
    ]],
    ['Recovery', [
      { id: 'hold', title: 'Recovery hold', desc: 'How long the server waits between a recovery being started and its key being released. The member\'s devices are told and can object. A second recovery officer has to approve as well.', enforce: 'server', value: '24 hours', options: ['24 hours', '72 hours', '7 days'] }
    ]]
  ];

  const audit = [
    { id: 'e4218', time: '2 Dec, 15:42', day: 0, actor: 'Aiko Tanaka', category: 'Policy', event: 'Published policy version 14', target: 'Policy', source: 'org', detail: [['Change', 'Recovery hold set to 24 hours'], ['Policy version', '13 → 14']] },
    { id: 'e4217', time: '2 Dec, 15:10', day: 0, actor: 'Mara Demo', category: 'Members', event: 'Invited a member as Auditor', target: 'grace.obi@example.com', source: 'org', detail: [['Role', 'Auditor'], ['Expires', '9 Dec 2026']] },
    { id: 's88213', time: '2 Dec, 14:31', day: 0, actor: 'Tomás Silva', category: 'Sign-in', event: 'Sign-in refused after repeated attempts', target: 'Account', source: 'server', detail: [['Network', '203.0.113.0/24'], ['Limit', '5 attempts in 15 minutes'], ['Refused until', '2 Dec, 14:46']] },
    { id: 's88190', time: '2 Dec, 13:58', day: 0, actor: 'Kwame Mensah', category: 'Devices', event: 'Registered a device', target: 'Android, app 1.4.2', source: 'server', detail: [['Method', 'Approved from a signed-in device'], ['Network', '198.51.100.0/24']] },
    { id: 'c50177', time: '2 Dec, 11:20', day: 0, actor: 'Jonas Weber', category: 'Items', event: 'Copied a password', target: 'Item 7F3A…C21B in Engineering', source: 'client', detail: [['Item id', '7F3A-90D2-44E1-C21B'], ['Vault', 'Engineering'], ['Device', 'Linux, app 1.4.2']] },
    { id: 'e4216', time: '2 Dec, 10:02', day: 0, actor: 'Sofia Rossi', category: 'Recovery', event: 'Started recovery of a member\'s account', target: 'Felix Braun', source: 'org', detail: [['Reason given', 'Forgot master password after leave'], ['Hold ends', '3 Dec, 10:02'], ['Member notified', 'On 2 devices and by email']] },
    { id: 'e4215', time: '1 Dec, 17:46', day: 1, actor: 'Aiko Tanaka', category: 'Vaults', event: 'Rotated a vault key', target: 'Vendor portals', source: 'org', detail: [['Cause', 'Sam Okafor was removed'], ['Re-encryption', '9 of 24 items']] },
    { id: 'e4214', time: '1 Dec, 17:46', day: 1, actor: 'Aiko Tanaka', category: 'Vaults', event: 'Rotated a vault key', target: 'Finance', source: 'org', detail: [['Cause', 'Sam Okafor was removed'], ['Re-encryption', '22 of 37 items']] },
    { id: 'e4213', time: '1 Dec, 17:45', day: 1, actor: 'Aiko Tanaka', category: 'Members', event: 'Removed a member', target: 'Sam Okafor', source: 'org', detail: [['Vaults affected', 'Finance, Vendor portals'], ['Devices revoked', '2']] },
    { id: 's87944', time: '1 Dec, 16:12', day: 1, actor: 'Priya Nair', category: 'Sharing', event: 'Created a share link', target: 'Item 1B0E…77A4 in Vendor portals', source: 'server', detail: [['Item id', '1B0E-3C55-A910-77A4'], ['Expires', '8 Dec 2026'], ['Views allowed', '10']] },
    { id: 's87801', time: '1 Dec, 09:30', day: 1, actor: 'Lena Fischer', category: 'Audit log', event: 'Exported the audit log', target: 'Last 30 days, JSON lines', source: 'server', detail: [['Entries', '612']] },
    { id: 'e4212', time: '30 Nov, 14:05', day: 2, actor: 'Mara Demo', category: 'Members', event: 'Invited a member as Member', target: 'hannah.lee@example.com', source: 'org', detail: [['Groups', 'Sales'], ['Expires', '7 Dec 2026']] },
    { id: 's87102', time: '30 Nov, 10:18', day: 2, actor: 'Ines Castillo', category: 'Sign-in', event: 'Signed in on a new device', target: 'Windows, app 1.4.2', source: 'server', detail: [['Method', 'Password with Secret Key'], ['Two-step', 'None set'], ['Network', '192.0.2.0/24']] },
    { id: 'e4211', time: '28 Nov, 16:40', day: 4, actor: 'Aiko Tanaka', category: 'Members', event: 'Suspended a member', target: 'Noor Rahman', source: 'org', detail: [['Effect', 'Sign-in and sync refused']] },
    { id: 'e4210', time: '28 Nov, 09:12', day: 4, actor: 'Aiko Tanaka', category: 'Vaults', event: 'Gave a group access to a vault', target: 'Security → Engineering, View', source: 'org', detail: [['Members added', '2']] },
    { id: 'c49020', time: '27 Nov, 15:33', day: 5, actor: 'Chloe Martin', category: 'Items', event: 'Viewed a password', target: 'Item C4D1…0E62 in Sales shared', source: 'client', detail: [['Item id', 'C4D1-7A20-B3F9-0E62'], ['Vault', 'Sales shared'], ['Device', 'macOS, app 1.4.2']] },
    { id: 'e4209', time: '26 Nov, 11:00', day: 6, actor: 'Mara Demo', category: 'Members', event: 'Invited a member as Member', target: 'yusuf.kaya@example.com', source: 'org', detail: [['Groups', 'Support'], ['Expires', '3 Dec 2026']] }
  ];

  const current = ['mara:0', 'mara:1', 'aiko:0', 'aiko:1', 'aiko:2', 'kwame:0', 'kwame:1', 'sofia:0', 'sofia:1', 'omar:0', 'priya:0'];
  for (const member of members) member.devices.forEach((device, index) => device.push(member.id === 'felix' ? 12 : current.includes(member.id + ':' + index) ? 14 : 13));

  const policyHistory = { 14: '2 Dec 2026, 15:42', 13: '12 Nov 2026', 12: '3 Oct 2026' };
  const sso = {
    linked: true, since: '14 Sep 2026', by: 'Mara Demo', last: 'Today, 15:31',
    providers: [{ id: 'example-idp', name: 'Example IdP', kind: 'OpenID Connect', issuer: 'https://id.example.com/realms/works' }],
    mappings: [['eng-all', 'engineering'], ['finance-team', 'finance'], ['sales', 'sales'], ['support-desk', 'support'], ['secops', 'security']]
  };
  const serverMinimum = { twoStep: 0, methods: 0 };

  window.ORG = { name: 'Example Works', policyVersion: 14, policyHistory, logEntries: 4218, recoveryKey: { created: '12 Oct 2026' }, sso, serverMinimum, members, roles, permissions, groups, vaults, policies, audit };
})();
