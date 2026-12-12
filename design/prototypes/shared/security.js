(() => {
  const { h, icon, status, menu, dialog, announce } = Kit;
  const I = Items;
  const CATS = [
    ['attention', 'Needs attention', 'nav.attention'],
    ['breached', 'Found in a breach', 'finding.breached', 'A password in a list of leaked passwords is known to attackers, whichever account it leaked from. It does not mean this account was broken into.'],
    ['reused', 'Reused passwords', 'finding.reused', 'Compared on this device. A reused password means one leak opens several accounts.'],
    ['weak', 'Weak passwords', 'finding.weak', 'Worked out on this device from how predictable each password is, the same measure the strength meter uses. Passwords it rates Weak or Fair are listed.'],
    ['two-step', 'Two-step available', 'finding.two-step', 'From a public list of sites that support two-step sign-in or passkeys. Obsidian downloads the whole list; it does not look your sites up one by one.'],
    ['expiring', 'Expiring or due', 'finding.expiring', 'From the expiry dates and rotation reminders you set on items.'],
    ['devices', 'Devices and sign-ins', 'finding.devices', 'Devices registered to your account, and the sign-ins the server recorded for it.'],
    ['recovery', 'Recovery', 'finding.recovery', 'How you get back in if you lose a device or forget your master password.'],
    ['hidden', 'Dismissed', 'action.mute', 'Findings you chose not to see. A dismissed password finding comes back when that password changes, and you can bring any of them back here.']
  ];
  const PASSWORD = ['breached', 'reused', 'weak'];
  const REUSED = [['mail-work', 'sso', 'forge'], ['tv', 'router']];
  const FINDINGS = [
    { id: 'breach', cat: 'breached', item: 'shop', kind: 'danger', label: 'In a breach list', rank: 1, said: 'is in a breach list', detail: 'The password is known. Change this one first.' },
    { id: 'cert', cat: 'expiring', item: 'cert', kind: 'warning', label: 'Expires in 12 days', rank: 1.5, detail: '14 Dec 2026.' },
    ...REUSED.flatMap(group => group.map(id => ({ id: 'reuse-' + id, cat: 'reused', item: id, kind: 'warning', label: 'Reused', rank: 2 - group.length / 100, group }))),
    { id: 'weak', cat: 'weak', item: 'shop', kind: 'warning', label: 'Weak', rank: 3, said: 'is easy to guess', detail: 'Easy to guess.' },
    { id: 'weak-nas', cat: 'weak', item: 'nas', kind: 'warning', label: 'Weak', rank: 3, said: 'is easy to guess', detail: 'Easy to guess.' },
    { id: 'fair-bank', cat: 'weak', item: 'bank', kind: 'warning', label: 'Fair', rank: 3.5, said: 'could be guessed with enough tries', detail: 'Could be guessed with enough tries.' },
    { id: 'totp-tv', cat: 'two-step', item: 'tv', kind: 'info', label: 'Two-step available', action: 'Set up', detail: 'streaming.example supports an authenticator app. Obsidian can keep the one-time code.' },
    { id: 'totp-shop', cat: 'two-step', item: 'shop', kind: 'info', label: 'Two-step available', action: 'Set up', detail: 'shop.example.net supports an authenticator app.' },
    { id: 'passkey-forge', cat: 'two-step', item: 'forge', kind: 'info', label: 'Passkey available', detail: 'git.example.org supports passkeys.' },
    { id: 'rotate-db', cat: 'expiring', item: 'db', kind: 'info', label: 'Rotation due', detail: 'You asked for a reminder every 90 days. Due since 28 Nov.' },
    { id: 'expire-api', cat: 'expiring', item: 'api', kind: 'info', label: 'Expires in 30 days', detail: '1 Jan 2027.' }
  ];

  const SIGNINS = [
    { kind: 'Desktop app on Linux', icon: 'device.laptop', when: 'Today, 15:36', network: '198.51.100.0/24', here: true },
    { kind: 'Phone app on Android', icon: 'device.phone', when: 'Today, 08:12', network: '203.0.113.0/24' },
    { kind: 'Browser on Windows', icon: 'device.browser', when: '30 Nov, 21:14', network: '192.0.2.0/24', shared: true },
    { kind: 'Browser extension in Firefox', icon: 'device.extension', when: '28 Nov, 09:40', network: '198.51.100.0/24' },
    { kind: 'Desktop app on Linux', icon: 'device.laptop', when: '21 Nov, 18:05', network: '198.51.100.0/24' }
  ];
  const MIRROR = 'breach.example.org';

  const item = id => DEMO.items.find(entry => entry.id === id);
  const plural = (n, one, many = one + 's') => `${n} ${n === 1 ? one : many}`;
  const others = finding => {
    const [first, ...rest] = finding.group.filter(id => id !== finding.item).map(id => item(id).title);
    return rest.length > 1 ? `${first} and ${rest.length} other items` : [first, ...rest].join(' and ');
  };

  function create(opts = {}) {
    const compact = Boolean(opts.compact);
    const S = { cat: compact ? null : 'attention', hidden: new Set(), breach: true, source: 'default', notice: false, run: null, loading: false, checked: 14, hold: false, clear: false, last: null, alerts: [], devices: {}, kit: null, strip: null };
    const cats = CATS.filter(cat => !opts.checks || opts.checks.includes(cat[0]));
    const has = id => cats.some(cat => cat[0] === id);
    const el = h('div', { class: 'sc' + (compact ? ' sc--compact' : '') });
    const tileSize = compact ? 40 : 28;
    const openMenu = opts.menu || ((anchor, title, items) => menu(anchor, items, { label: title, align: 'end' }));
    const btn = (text, onclick, cls = '') => h('button', { type: 'button', class: 'btn ' + cls, onclick, text });

    const server = DEMO.account.server;
    const checking = () => S.breach && S.source !== 'off' && !S.notice;
    const active = () => S.clear || S.loading || !S.checked ? [] : FINDINGS.filter(finding => has(finding.cat) && !S.hidden.has(finding.id) && (checking() || finding.cat !== 'breached'));
    const inCat = cat => active().filter(finding => finding.cat === cat);
    const urgent = () => active().filter(finding => finding.kind !== 'info').sort((a, b) => a.rank - b.rank);
    const pendingDevice = () => !S.clear && has('devices');
    const count = cat => cat === 'attention' ? new Set(urgent().map(finding => finding.item)).size + (pendingDevice() ? 1 : 0) + (S.hold ? 1 : 0) + S.alerts.length
      : cat === 'devices' ? (pendingDevice() ? 1 : 0) + Object.values(S.devices).filter(now => now?.kind === 'danger').length
      : cat === 'recovery' ? (S.hold ? 1 : 0) + (S.kit?.kind === 'warning' ? 1 : 0)
      : cat === 'hidden' ? S.hidden.size
      : inCat(cat).length;

    function go(cat, focus = true) {
      S.cat = cat;
      S.last = null;
      render();
      opts.onChange?.();
      if (focus) (el.querySelector('#sc-pane-title') || el.querySelector('.sc-cat'))?.focus();
    }

    function hide(finding) {
      S.hidden.add(finding.id);
      S.last = finding;
      render();
      announce(`${item(finding.item).title}: ${finding.label} dismissed`);
      el.querySelector('.sc__undo .btn')?.focus();
    }

    function restore(finding) {
      S.hidden.delete(finding.id);
      S.last = null;
      render();
      announce(`${item(finding.item).title}: ${finding.label} is shown again`);
      el.querySelector('#sc-pane-title')?.focus();
    }

    const open = entry => (opts.onOpen ? opts.onOpen(entry) : announce(`Opens ${entry.title} in the vault`));
    const told = finding => finding.detail || `Same password as ${others(finding)}.`;
    const aside = finding => (PASSWORD.includes(finding.cat) ? item(finding.item).sub + ' · ' : '') + I.vaultOf(item(finding.item)).name;

    function row({ lead, title, aside, kind, label, also = [], detail, actions, onOpen }) {
      const body = h('span', { class: 'finding__body' },
        h('span', { class: 'finding__title' }, h('span', { text: title }), aside && h('span', { class: 'finding__aside', text: aside })),
        h('span', { class: 'finding__line' }, kind && status(kind, label), also.map(extra => status(extra.kind, extra.label)), detail && h('span', { class: 'c-secondary' }, detail)));
      return h('li', { class: 'finding' }, onOpen ? h('button', { type: 'button', class: 'finding__open', onclick: onOpen }, lead, body) : [lead, body],
        actions && h('div', { class: 'finding__actions' }, actions));
    }

    function findingRow(finding, also = [], detail = told(finding)) {
      const entry = item(finding.item);
      const name = `${entry.title}, ${finding.label.toLowerCase()}`;
      const until = PASSWORD.includes(finding.cat) ? 'Hide until this password changes' : 'Hide until this item changes';
      return row({
        lead: I.itemTile(entry, tileSize), title: entry.title, aside: aside(finding), kind: finding.kind, label: finding.label, also, detail,
        onOpen: () => open(entry),
        actions: [
          finding.action && btn(finding.action, () => announce(`Opens ${entry.title} in the vault`)),
          h('button', { type: 'button', class: 'icon-btn', 'aria-label': 'More for ' + name, 'aria-haspopup': compact ? 'dialog' : 'menu', 'aria-expanded': compact ? null : 'false',
            onclick: event => openMenu(event.currentTarget, name, [
              entry.host && { label: 'Open website', icon: 'action.open', hint: entry.host, onSelect: () => announce(`Opens ${entry.host} in your browser`) },
              entry.host && { sep: true },
              ...[finding, ...also].map(one => ({ label: also.length ? `Dismiss “${one.label}”` : 'Dismiss', icon: 'action.mute', hint: until, onSelect: () => hide(one) }))
            ].filter(Boolean)) }, icon('action.more', compact ? 20 : 16))
        ]
      });
    }

    function deviceRequest() {
      return row({
        lead: h('span', { class: 'tile' + (compact ? ' tile--40' : ''), 'aria-hidden': 'true' }, icon('device.tablet', compact ? 20 : 16)),
        title: 'Tablet (iPadOS) is asking to join', kind: 'warning', label: 'Waiting for you', detail: 'Requested today at 15:42. Approve it only if it is yours.',
        actions: btn('Review', () => announce('Opens Settings › Devices'))
      });
    }

    function holdBanner() {
      return h('div', { class: 'banner status--warning sc__hold', role: 'status' }, icon('state.hold'),
        h('div', { class: 'stack stack--8' },
          h('span', null, h('strong', { text: 'A recovery of your account is waiting.' }), ' It was started today at 10:02 with your Recovery Key and finishes on 9 Dec 2026. If that was you, there is nothing to do.'),
          h('span', { class: 'cluster cluster--wrap' },
            btn('Cancel recovery', () => { const box = dialog({
              title: 'Cancel this recovery?',
              body: h('p', { class: 'c-secondary', text: 'The recovery stops and your master password stays as it is. If you did not start it, someone has your Recovery Key: make a new recovery kit next.' }),
              actions: [btn('Keep it running', () => box.close()), h('button', { type: 'button', class: 'btn btn--primary', autofocus: true, text: 'Cancel recovery', onclick: () => { box.close(); S.hold = false; render(); announce('Recovery cancelled'); } })]
            }); }),
            btn('It was me', () => { S.hold = false; render(); announce('Recovery left running'); }, 'btn--quiet'))));
    }

    function alertBanner(alert) {
      return h('div', { class: `banner status--${alert.kind} sc__hold`, role: 'status' }, icon(alert.icon),
        h('div', { class: 'stack stack--8' },
          h('span', null, h('strong', { text: alert.title }), ' ' + alert.text),
          h('span', { class: 'cluster cluster--wrap' }, btn(alert.action, alert.onAction))));
    }

    function explain() {
      const step = (n, text) => h('li', null, h('span', { class: 'count', 'aria-hidden': 'true', text: n }), h('span', { text }));
      const service = S.source === 'mirror' ? MIRROR : 'Have I Been Pwned';
      const box = dialog({
        title: 'How the breach check works', wide: true,
        body: h('div', { class: 'stack stack--16' },
          h('ol', { class: 'facts' },
            step(1, 'On this device, Obsidian turns each password into a SHA-1 hash, a fixed-length fingerprint of 40 characters.'),
            step(2, `It sends only the first 5 characters of that hash, for example 5BAA6, to ${service}.`),
            step(3, 'The service answers with every leaked hash that starts with those 5 characters. Obsidian asks for a padded answer, so its size gives less away.'),
            step(4, 'Obsidian looks for the full hash in that answer, here on this device. The service never learns which one was yours, or whether any matched.')),
          h('div', { class: 'banner status--neutral', role: 'note' }, icon('status.info'),
            h('span', null, h('strong', { text: 'What the service can see: ' }), 'for each lookup, those 5 characters, the time and this device\'s network address. It also sees how many lookups there are, about one for each different password, and could tell when the same set is checked again. It never gets a password, a full hash, a site, a username or your account.')),
          h('p', { class: 'c-secondary t-body-sm', text: S.source === 'mirror' ? `The admin of ${server} pointed this check at ${MIRROR}, their own copy of the list. Have I Been Pwned is not contacted.`
            : S.source === 'off' ? `The admin of ${server} turned this check off for everyone on that server, so none of this happens.`
            : 'On a self-hosted server, the admin can point this check at their own copy of the list or turn it off for everyone.' })),
        actions: [h('button', { type: 'button', class: 'btn btn--primary', autofocus: true, onclick: () => box.close(), text: 'Close' })]
      });
    }

    function noticeBanner() {
      const done = text => { S.notice = false; render(); announce(text); (el.querySelector('#sc-pane-title') || el.querySelector('.sc-cat'))?.focus(); };
      return h('div', { class: 'banner status--info sc__hold', role: 'status' }, icon('finding.breached'),
        h('div', { class: 'stack stack--8' },
          h('span', null, h('strong', { text: 'The breach check has not run yet.' }), ` It compares your passwords with ${S.source === 'mirror' ? `a list of leaked passwords at ${MIRROR}, chosen by the admin of ${server}` : 'the Have I Been Pwned list of leaked passwords'}. Only the first 5 characters of each password's SHA-1 hash leave this device, in ${plural(S.checked, 'lookup')}. Nothing is sent until you choose here.`),
          h('span', { class: 'cluster cluster--wrap' },
            btn('Start checking', () => done('Breach check on. First check started.'), 'btn--primary'),
            btn('Leave it off', () => { S.breach = false; done('Breach check off. Nothing was sent.'); }),
            btn('How it works', explain, 'btn--quiet'))));
    }

    function breachLine() {
      const off = S.source === 'off';
      const on = S.breach && !off;
      const service = S.source === 'mirror' ? MIRROR : 'Have I Been Pwned';
      const where = S.source === 'mirror' ? `${MIRROR}, set by the admin of ${server}` : service;
      const run = on && S.run;
      return h('div', { class: 'sc__note' },
        !on ? status('neutral', 'Breach check off') : run === 'running' ? status('info', 'Breach check running') : run === 'failed' ? status('warning', 'Breach check did not finish') : run === 'refused' ? status('warning', 'Breach check did not run') : status('success', 'Breach check on'),
        h('span', { class: 'c-secondary', text: off ? `Turned off for everyone on ${server} by its admin. No part of any password leaves this device, and Obsidian cannot tell you whether one of yours has leaked.`
          : !S.breach ? 'No part of any password leaves this device, and Obsidian cannot tell you whether one of yours has leaked.'
          : run === 'running' ? `${service} has answered 9 of ${plural(S.checked, 'lookup')}. You can keep working. The check stops if Obsidian locks.`
          : run === 'failed' ? `${service} stopped answering after 9 of ${plural(S.checked, 'lookup')}. The passwords behind the other ${S.checked - 9} were not checked. Nothing in your vault changed.`
          : run === 'refused' ? (S.source === 'mirror'
            ? `${MIRROR}, set by the admin of ${server}, leads to this device, so Obsidian did not connect to it. No part of any password was sent this time. Ask the admin to change that setting, then try again.`
            : `The address for ${service} leads to this device, so Obsidian did not connect to it. No part of any password was sent this time. A network filter or DNS blocker can cause this. Allow api.pwnedpasswords.com there, then try again.`)
          : `Last run today at 15:40 against ${where}. Runs again in 7 days. Only the first 5 characters of each password's SHA-1 hash leave this device.` }),
        h('span', { class: 'cluster' }, btn('How it works', explain),
          on && run !== 'running' && btn(run === 'failed' || run === 'refused' ? 'Try again' : 'Check now', () => { S.run = null; render(); announce('Breach check finished. Nothing new.'); }),
          !off && run !== 'running' && btn(S.breach ? 'Turn off' : 'Turn on', () => { S.breach = !S.breach; render(); announce('Breach check ' + (S.breach ? 'on' : 'off')); el.querySelector('.sc__note .btn:last-child')?.focus(); })));
    }

    function allClear(text, title = 'Nothing to do here', action) {
      return h('div', { class: 'empty' }, h('p', { class: 'empty__title', text: title }), h('p', { class: 'empty__text', text }), action);
    }

    function nothingFound() {
      if (!S.checked) return allClear('Logins and other items with a password are checked here as you add them.', 'No passwords to check yet');
      if (S.hidden.size) return allClear(`Everything Obsidian found is dismissed: ${plural(S.hidden.size, 'finding')}.`, 'Nothing left to do here', btn('Show dismissed', () => go('hidden')));
      const breach = !has('breached') ? '' : S.notice ? ' The breach check has not run, so Obsidian cannot say whether one has leaked.'
        : !checking() ? ' The breach check is off, so Obsidian cannot say whether one has leaked.' : ' None is in the breach list, last checked today at 15:40.';
      return allClear(`None of your ${plural(S.checked, 'password')} is weak or reused.${breach}`);
    }

    function checkingRows() {
      return h('div', { role: 'status', 'aria-label': 'Checking passwords' }, [[40, 56], [56, 40], [36, 60], [48, 36], [44, 52]].map(([title, line]) => h('div', { class: 'skeleton-row' },
        h('div', { class: 'skeleton', style: 'width:28px;height:28px' }),
        h('div', { class: 'stack stack--4 grow' }, h('div', { class: 'skeleton', style: `width:${title}%;height:12px` }), h('div', { class: 'skeleton', style: `width:${line}%;height:8px` })))));
    }

    function list(rows, emptyText) {
      return rows.length ? h('ul', { class: 'sc__list' }, rows) : allClear(emptyText);
    }

    function attentionPane() {
      const more = [['two-step', 'two-step suggestion'], ['expiring', 'date coming up', 'dates coming up']]
        .map(([cat, one, many]) => [cat, inCat(cat).filter(finding => finding.kind === 'info').length, one, many]).filter(entry => entry[1]);
      const byItem = Map.groupBy(urgent(), finding => finding.item);
      return [
        S.hold && holdBanner(),
        S.alerts.map(alertBanner),
        S.notice && noticeBanner(),
        byItem.size || pendingDevice() ? h('ul', { class: 'sc__list' }, [...byItem.values()].map(([first, ...rest]) => findingRow(first, rest)), pendingDevice() && deviceRequest()) : nothingFound(),
        more.length > 0 && h('p', { class: 'sc__more' }, 'Not urgent: ', more.map(([cat, n, one, many], index) => [index > 0 && ' and ',
          h('button', { type: 'button', class: 'link-btn', onclick: () => go(cat), text: plural(n, one, many) })]), '.')
      ];
    }

    function devicesPane() {
      const device = entry => {
        const now = S.devices[entry.name] || { kind: 'success', label: 'Registered', detail: entry.seen + '.', action: 'Revoke' };
        return row({
          lead: h('span', { class: 'tile' + (compact ? ' tile--40' : ''), 'aria-hidden': 'true' }, icon(entry.icon, compact ? 20 : 16)),
          title: entry.name, kind: now.kind, label: now.label, detail: now.detail,
          actions: entry.seen === 'This device' ? null : h('button', { type: 'button', class: 'btn', 'aria-label': now.name || `${now.action} ${entry.name}`, text: now.action,
            onclick: event => (opts.onRevoke ? opts.onRevoke(entry, event.currentTarget) : announce('Opens the revoke confirmation')) })
        });
      };
      return [
        S.strip && h('div', { class: 'sc__undo', role: 'status' }, status('success', S.strip)),
        list([pendingDevice() && deviceRequest(), ...DEMO.devices.filter(entry => S.devices[entry.name] !== null).map(device)].filter(Boolean)),
        h(compact ? 'h2' : 'h3', { class: 'sc__sub', text: 'Recent sign-ins' }),
        h('p', { class: 'sc__why', text: `Each time a device signed in to your account on ${server}. The network is the range the server saw, not a place. Unlocking a device that is already signed in happens on that device and is not listed.` }),
        h('ul', { class: 'sc__list' }, SIGNINS.map(entry => row({
          lead: h('span', { class: 'tile' + (compact ? ' tile--40' : ''), 'aria-hidden': 'true' }, icon(entry.icon, compact ? 20 : 16)),
          title: entry.kind, aside: entry.when,
          kind: entry.here ? 'success' : entry.shared ? 'neutral' : null, label: entry.here ? 'This device' : 'Shared computer',
          detail: [h('span', { class: 'sr-only', text: 'Network ' }), h('code', { class: 'mono', text: entry.network }), entry.shared && ' · nothing was kept in that browser']
        }))),
        h('p', { class: 'sc__more' }, btn('One of these was not you?', () => { const box = dialog({
          title: 'If a sign-in was not you',
          body: h('ol', { class: 'facts' },
            h('li', null, h('span', { class: 'count', 'aria-hidden': 'true', text: '1' }), h('span', { text: 'Change your master password in an Obsidian app. That shuts out anyone who knows the old one.' })),
            h('li', null, h('span', { class: 'count', 'aria-hidden': 'true', text: '2' }), h('span', { text: 'Check the device list above and revoke anything you do not recognise.' })),
            h('li', null, h('span', { class: 'count', 'aria-hidden': 'true', text: '3' }), h('span', { text: 'Make a new recovery kit, because signing in on a new browser needs your Secret Key.' }))),
          actions: [h('button', { type: 'button', class: 'btn btn--primary', autofocus: true, onclick: () => box.close(), text: 'Close' })]
        }); }))
      ];
    }

    function recoveryPane() {
      const ready = (glyph, title, kind, label, detail, action, onAction = () => announce('Opens Settings › Security')) => row({
        lead: h('span', { class: 'tile' + (compact ? ' tile--40' : ''), 'aria-hidden': 'true' }, icon(glyph, compact ? 20 : 16)), title, kind, label, detail,
        actions: action && btn(action, onAction)
      });
      const kit = S.kit || { kind: 'success', label: 'Saved', detail: 'Made on 2 Dec 2026. You confirmed you kept a copy.', action: 'Replace' };
      return [
        S.hold && holdBanner(),
        h('ul', { class: 'sc__list' },
          ready('field.file', 'Recovery kit', kit.kind, kit.label, kit.detail, kit.action, kit.onAction),
          ready('finding.two-step', 'Two-step on your Obsidian account', 'success', 'On', 'Security key and authenticator app.'),
          ready('state.shared', 'Emergency access', 'neutral', 'Not set up', 'Optional. Someone you choose could ask for access after a waiting time you set.', 'Set up'),
          ready('nav.organization', 'Example Works recovery', 'neutral', 'Not enrolled', 'Your organization asked on 12 Nov. If you enrol, a recovery officer could restore your personal vaults once a second officer approves and a 24-hour hold has passed. It stays your choice.', 'Review'))
      ];
    }

    function hiddenPane() {
      const rows = [...S.hidden].map(id => {
        const finding = FINDINGS.find(entry => entry.id === id);
        const entry = item(finding.item);
        return row({
          lead: I.itemTile(entry, tileSize), title: entry.title, aside: aside(finding), kind: 'neutral', label: `Dismissed: ${finding.label.toLowerCase()}`,
          detail: PASSWORD.includes(finding.cat) ? 'Comes back when this password changes.' : 'Comes back if this item changes.',
          actions: btn('Show again', () => restore(finding))
        });
      });
      return [list(rows, 'You have not dismissed anything.')];
    }

    function reusedPane() {
      const groups = [...Map.groupBy(inCat('reused'), finding => finding.group).values()];
      return [groups.length ? groups.map(rows => [
        h(compact ? 'h2' : 'h3', { class: 'sc__sub', text: `Same password in ${plural(rows[0].group.length, 'item')}` + (rows.length < rows[0].group.length ? `, ${rows[0].group.length - rows.length} dismissed` : '') }),
        h('ul', { class: 'sc__list' }, rows.map(finding => findingRow(finding, [], null)))])
        : allClear(S.checked ? 'No password is used in more than one item.' : 'There are no passwords to check yet.')];
    }

    function pane() {
      const [id, label, , why] = CATS.find(cat => cat[0] === S.cat);
      const body = S.loading ? [checkingRows()] : id === 'attention' ? attentionPane() : id === 'devices' ? devicesPane() : id === 'recovery' ? recoveryPane() : id === 'hidden' ? hiddenPane() : id === 'reused' ? reusedPane()
        : id === 'breached' && !checking() ? []
        : [list(inCat(id).map(finding => findingRow(finding)), !S.checked ? 'There are no passwords to check yet.'
          : id === 'breached' ? 'None of your passwords is in the breach list.' : id === 'weak' ? 'No password is rated Weak or Fair.' : 'Nothing found in this check.')];
      return h('section', { class: 'sc__pane', 'aria-labelledby': 'sc-pane-title' },
        h(compact ? 'h1' : 'h2', { id: 'sc-pane-title', tabindex: -1, text: label }),
        why && h('p', { class: 'sc__why', text: why }),
        id === 'breached' && (S.notice ? noticeBanner() : breachLine()),
        S.last && h('div', { class: 'sc__undo', role: 'status' },
          h('span', { text: `Dismissed: ${item(S.last.item).title}, ${S.last.label.toLowerCase()}.` }), btn('Undo', () => restore(S.last))),
        body);
    }

    function nav() {
      return h('nav', { class: 'sc__nav', 'aria-label': 'Security checks' }, h('ul', null, cats.map(([id, label, glyph]) => h('li', null, h('button', {
        type: 'button', class: 'sc-cat', 'aria-current': !compact && S.cat === id ? 'true' : null, onclick: () => go(id)
      }, icon(glyph, compact ? 20 : 16), h('span', { class: 'sc-cat__label', text: label }),
      count(id) > 0 && h('span', { class: 'count', text: count(id) }),
      id === 'breached' && S.notice && h('span', { class: 'sc-cat__state', text: 'Not run' }),
      compact && icon('chevron.right', 20))))));
    }

    function head() {
      const n = count('attention');
      return h('header', { class: 'sc__head' },
        !compact && h('h1', { tabindex: -1, text: 'Security Center' }),
        h('p', { class: 'sc__checked' },
          S.loading ? status('neutral', 'Checking') : !S.checked ? status('neutral', 'Nothing to check yet') : n ? status('warning', plural(n, 'thing') + ' to look at') : status('success', 'Nothing needs attention'),
          h('span', { text: S.loading ? 'Working through your passwords on this device.' : !S.checked ? 'No item in your vaults has a password yet.'
            : `${plural(S.checked, 'password')} checked on this device.` + (!has('breached') ? '' : S.notice ? ' The breach check has not run.' : S.run === 'failed' ? ' The breach check did not finish.' : S.run === 'refused' ? ' The breach check did not run.' : '') }),
          S.hidden.size > 0 && h('button', { type: 'button', class: 'link-btn', onclick: () => go('hidden'), text: `${S.hidden.size} dismissed` })));
    }

    function render() {
      el.replaceChildren(...(compact ? (S.cat ? [pane()] : [head(), S.hold && holdBanner(), S.alerts.map(alertBanner), S.notice && noticeBanner(), nav()]) : [head(), nav(), pane()]).flat().filter(Boolean));
    }

    render();
    return {
      el, go,
      set(patch) { Object.assign(S, patch); render(); },
      hide(id) { S.hidden.add(id); S.last = FINDINGS.find(finding => finding.id === id); render(); },
      notice(id) {
        const found = active().filter(finding => finding.item === id && PASSWORD.includes(finding.cat)).sort((a, b) => a.rank - b.rank);
        if (!found.length) return null;
        const said = new Intl.ListFormat('en-GB').format(found.map(finding => finding.said || `is also used in ${others(finding)}`));
        const { host } = item(id);
        return h('div', { class: `banner status--${found[0].kind}`, role: 'note' }, icon('status.' + found[0].kind),
          h('span', null, h('strong', { text: `This password ${said}.` }), ` Change it ${host ? 'on ' + host : 'where it is used'}, then save the new one here with Edit.`));
      },
      get ids() { return active().map(finding => finding.id); },
      get category() { return S.cat && CATS.find(cat => cat[0] === S.cat)[1]; }
    };
  }

  window.Security = { create };
})();
