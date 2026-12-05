(() => {
  const { h, icon, menu, popover, dialog, tile, status, announce, flash } = Kit;
  const D = window.DEMO;
  const I = window.Items;
  const MOD = /Mac|iPhone|iPad/.test(navigator.platform) ? '⌘' : 'Ctrl+';
  const SORTS = [['recent', 'Recently modified'], ['title', 'Title'], ['created', 'Date created']];
  const COLORS = ['red', 'orange', 'amber', 'green', 'teal', 'blue', 'violet', 'pink'];
  const VAULT_ICONS = ['vault.home', 'vault.work', 'vault.family', 'vault.travel', 'vault.finance', 'vault.servers', 'vault.shopping', 'vault.health', 'vault.games', 'vault.study'];
  const WIDTHS = { sidebar: [200, 320, 240], list: [320, 420, 360] };
  const sameScope = (a, b) => a.kind === b.kind && a.id === b.id;
  const article = word => (/^[aeiou.]/i.test(word) && !/^ssh/i.test(word) ? 'an ' : 'a ') + word;
  let seq = 0;

  function mount(root, opts = {}) {
    const platform = opts.platform || 'desktop';
    const touch = platform === 'tablet';
    const web = platform === 'web';
    const KEYS = web ? { newItem: 'N', totp: 'T', lock: 'L L' } : { newItem: MOD + 'N', totp: MOD + 'T', lock: MOD + 'Shift+L' };
    const lock = () => { location.href = web ? 'new-device.html?state=web-return' : 'unlock.html' + location.search; };
    const key = name => web && !S.singleKeys ? null : KEYS[name];
    let lastL = 0;
    const glyph = touch ? 20 : 16;
    const S = {
      items: D.items.slice(), scope: { kind: 'all' }, query: '', type: null, sort: 'recent', active: 'mail', cursor: 'mail',
      checked: new Set(), view: { kind: 'item' }, collapsed: false, typesOpen: false, page: opts.page || null, offline: false, loading: false,
      layout: 'wide', dirty: false, singleKeys: true, maintenance: null
    };

    const sidebar = h('nav', { class: 'sidebar', 'aria-label': 'Vaults and filters' });
    const sidebarSplit = h('div', { class: 'splitter splitter--sidebar', 'aria-label': 'Resize sidebar' });
    const listPane = h('section', { class: 'list-pane', 'aria-label': 'Item list' });
    const listSplit = h('div', { class: 'splitter splitter--list', 'aria-label': 'Resize item list' });
    const detail = h('section', { class: 'detail-pane', tabindex: -1, 'aria-label': 'Item details' });
    const pageEl = h('section', { class: 'vault__page', tabindex: -1, hidden: true, 'aria-label': 'Page' });
    const scrim = h('div', { class: 'vault__scrim', hidden: true, onclick: () => setDrawer(false) });
    const listHead = h('div');
    const listEl = h('div', { class: 'listbox', role: 'listbox', tabindex: 0, 'aria-label': 'Items' });
    const emptyEl = h('div');
    const listScroll = h('div', { class: 'list-pane__scroll' }, listEl, emptyEl);
    let searchInput, newButton, syncNav;

    root.classList.add('vault');
    root.dataset.platform = platform;
    root.dataset.stack = 'list';
    listPane.append(listHead, listScroll);
    root.append(sidebar, h('main', { class: 'vault__main' }, sidebarSplit, listPane, listSplit, detail, pageEl), scrim);

    const sidebarMode = () => S.layout === 'narrow' || (touch && S.layout === 'medium') ? 'drawer' : S.layout === 'medium' || S.collapsed ? 'rail' : 'expanded';
    const itemById = id => S.items.find(item => item.id === id);
    const rowEl = id => listEl.querySelector(`[data-id="${id}"]`);
    const count = scope => S.items.filter(item => inScope(item, scope)).length;

    function inScope(item, scope = S.scope) {
      return scope.kind === 'all' || (scope.kind === 'favourites' && item.fav) || (scope.kind === 'vault' && item.vault === scope.id)
        || (scope.kind === 'type' && item.type === scope.id) || (scope.kind === 'tag' && (item.tags || []).includes(scope.id));
    }

    function scopeInfo(scope = S.scope) {
      if (scope.kind === 'vault') {
        const vault = D.vaults.find(v => v.id === scope.id);
        return { label: vault.name, glyph: I.vaultTile(vault, 20) };
      }
      if (scope.kind === 'type') return { label: D.types[scope.id].label, glyph: icon(D.types[scope.id].icon, glyph) };
      if (scope.kind === 'tag') return { label: scope.id, glyph: icon('nav.tags', glyph) };
      if (scope.kind === 'favourites') return { label: 'Favourites', glyph: icon('nav.favourites', glyph) };
      if (scope.kind === 'trash') return { label: 'Trash', glyph: icon('nav.trash', glyph) };
      return { label: 'All items', glyph: icon('nav.all-items', glyph) };
    }

    function visible() {
      const list = S.items.filter(item => inScope(item) && (!S.type || item.type === S.type) && I.matches(item, S.query));
      if (S.sort === 'title') return list.sort((a, b) => a.title.localeCompare(b.title));
      const key = S.sort === 'created' ? 'created' : 'modified';
      return list.sort((a, b) => b[key].localeCompare(a[key]));
    }

    function groupOf(item) {
      return S.sort === 'title' ? item.title[0].toUpperCase() : S.sort === 'created' ? item.created.slice(0, 4) : I.recency(item.modified);
    }

    function guard(next) {
      if (!S.dirty) return next();
      const el = dialog({
        title: 'Discard this item?',
        body: h('p', { class: 'c-secondary', text: 'What you entered has not been saved.' }),
        actions: [
          h('button', { type: 'button', class: 'btn', autofocus: true, onclick: () => el.close(), text: 'Keep editing' }),
          h('button', { type: 'button', class: 'btn btn--danger', onclick: () => { S.dirty = false; el.close(); next(); }, text: 'Discard' })
        ]
      });
    }

    function setDrawer(open) {
      root.dataset.drawer = open ? 'open' : 'closed';
      scrim.hidden = !open;
      if (open) sidebar.querySelector('.nav-row[tabindex="0"]')?.focus();
    }

    function setScope(scope) {
      guard(() => {
        S.scope = scope;
        S.page = null;
        S.type = null;
        S.checked.clear();
        const list = visible();
        if (S.layout !== 'narrow' && !list.some(item => item.id === S.active)) S.active = S.cursor = list[0]?.id || null;
        S.view = { kind: 'item' };
        root.dataset.stack = 'list';
        setDrawer(false);
        render();
      });
    }

    function showPage(title, body) {
      guard(() => {
        S.page = { title, body };
        pageEl.setAttribute('aria-label', title);
        setDrawer(false);
        render();
        pageEl.focus();
      });
    }

    function outOfScope(title) {
      if (opts.links?.[title]) { location.href = opts.links[title]; return; }
      showPage(title, opts.pages?.[title]?.() || h('div', { class: 'proto-note' }, h('strong', { text: title }), h('span', { text: 'This destination is not part of this prototype. It is designed in a later task.' })));
    }

    function navRow(label, lead, scope, total, extra) {
      return h('button', {
        type: 'button', class: 'nav-row', 'data-tip': 'right', 'data-label': label, 'aria-label': total != null ? `${label}, ${total} ${total === 1 ? 'item' : 'items'}` : label,
        'aria-current': !S.page && scope && sameScope(scope, S.scope) ? 'true' : null,
        onclick: () => setScope(scope)
      }, lead, h('span', { class: 'nav-row__label', text: label }), extra, total != null && h('span', { class: 'count', text: total }));
    }

    function renderSidebar() {
      const hadFocus = sidebar.contains(document.activeElement);
      const mode = sidebarMode();
      const usedTypes = Object.keys(D.types).filter(id => count({ kind: 'type', id }));
      const usedTags = D.tags.filter(tag => count({ kind: 'tag', id: tag }));
      const pageRow = (label, name, total) => h('button', {
        type: 'button', class: 'nav-row', 'data-tip': 'right', 'data-label': label, 'aria-label': label,
        'aria-current': S.page?.title === label ? 'true' : null, onclick: () => outOfScope(label)
      }, icon(name, glyph), h('span', { class: 'nav-row__label', text: label }), total != null && h('span', { class: 'count', text: total }));

      sidebar.replaceChildren(
        h('div', { class: 'sidebar__scroll' },
          h('div', { class: 'nav-list' },
            navRow('All items', icon('nav.all-items', glyph), { kind: 'all' }, count({ kind: 'all' })),
            navRow('Favourites', icon('nav.favourites', glyph), { kind: 'favourites' }, count({ kind: 'favourites' })),
            (opts.navPages || []).map(([label, name, total]) => pageRow(label, name, total?.()))),
          h('div', { class: 'nav-head' }, h('span', { text: 'Vaults' }),
            h('button', { type: 'button', class: 'icon-btn icon-btn--sm', 'aria-label': 'New vault', 'data-tip': 'end', onclick: () => vaultDialog() }, icon('action.add', 14))),
          h('div', { class: 'nav-list' }, D.vaults.map(vault => {
            const row = navRow(vault.name, I.vaultTile(vault, 20), { kind: 'vault', id: vault.id }, count({ kind: 'vault', id: vault.id }),
              vault.shared && h('span', { class: 'row__marker' }, icon('state.shared', 14), h('span', { class: 'sr-only', text: `Shared with ${vault.shared} people` })));
            row.addEventListener('contextmenu', event => {
              event.preventDefault();
              menu({ x: event.clientX, y: event.clientY, focusTarget: row }, [
                { label: 'New item in ' + vault.name, icon: 'action.add', onSelect: () => typePicker(newButton, vault.id) },
                { label: 'Edit vault', icon: 'action.edit', onSelect: () => vaultDialog(vault) }
              ], { label: vault.name });
            });
            return row;
          })),
          usedTypes.length > 0 && h('div', { class: 'nav-head nav-section--optional' },
            h('button', { type: 'button', class: 'nav-head__toggle', 'aria-expanded': String(S.typesOpen), onclick: () => { S.typesOpen = !S.typesOpen; renderSidebar(); sidebar.querySelector('.nav-head__toggle').focus(); } },
              'Types', icon(S.typesOpen ? 'chevron.down' : 'chevron.right', 12))),
          S.typesOpen && h('div', { class: 'nav-list nav-section--optional' }, usedTypes.map(id => navRow(D.types[id].label, icon(D.types[id].icon, glyph), { kind: 'type', id }, count({ kind: 'type', id })))),
          usedTags.length > 0 && h('div', { class: 'nav-head nav-section--optional' }, h('span', { text: 'Tags' })),
          h('div', { class: 'nav-list nav-section--optional' }, usedTags.map(tag => navRow(tag, icon('nav.tags', glyph), { kind: 'tag', id: tag }, count({ kind: 'tag', id: tag }))))),
        h('div', { class: 'sidebar__foot' },
          pageRow('Security Center', 'nav.security'),
          navRow('Trash', icon('nav.trash', glyph), { kind: 'trash' }, D.trash),
          pageRow('Settings', 'nav.settings'),
          h('div', { class: 'account' },
            h('button', { type: 'button', class: 'account__who', 'aria-haspopup': 'menu', 'aria-expanded': 'false', 'aria-label': `Account: ${S.local ? 'local vault' : D.account.name}, ${S.local ? 'this device only' : S.offline ? 'offline' : 'synced'}`, onclick: event => accountMenu(event.currentTarget) },
              S.local ? h('span', { class: 'avatar', 'aria-hidden': 'true' }, icon('device.laptop', 14)) : h('span', { class: 'avatar', 'aria-hidden': 'true', text: D.account.initials }),
              h('span', { class: 'account__text' },
                h('span', { class: 'account__name', text: S.local ? 'Local vault' : D.account.name }),
                h('span', { class: 'account__sync' }, !S.local && icon(S.offline ? 'state.offline' : 'state.synced', 12), S.local ? 'This device only' : S.offline ? 'Offline' : platform === 'web' ? 'Web vault' : 'Synced'))),
            h('button', { type: 'button', class: 'icon-btn', 'aria-label': 'Lock', 'data-tip': mode === 'rail' ? 'right' : 'top', onclick: lock }, icon('action.lock', glyph)),
            mode !== 'drawer' && S.layout === 'wide' && h('button', { type: 'button', class: 'icon-btn', 'aria-label': S.collapsed ? 'Expand sidebar' : 'Collapse sidebar', 'data-tip': mode === 'rail' ? 'right' : 'top-end', onclick: () => toggleSidebar() },
              icon(S.collapsed ? 'action.expand-sidebar' : 'action.collapse-sidebar', glyph)))));

      syncNav(sidebar.querySelector('.nav-row[aria-current="true"]'));
      if (hadFocus) sidebar.querySelector('.nav-row[tabindex="0"]')?.focus();
    }

    function toggleSidebar(force) {
      const next = force === undefined ? !S.collapsed : force;
      if (next === S.collapsed) return;
      S.collapsed = next;
      applyLayout();
      announce(S.collapsed ? 'Sidebar collapsed' : 'Sidebar expanded');
    }

    function accountMenu(anchor) {
      menu(anchor, [
        { heading: S.local ? 'This device only' : `${D.account.email} · ${D.account.server}` },
        S.local && { label: 'Connect to a server', icon: 'state.synced', onSelect: () => opts.connect?.() },
        { label: 'Settings', icon: 'nav.settings', onSelect: () => outOfScope('Settings') },
        { label: 'Lock', icon: 'action.lock', kbd: key('lock'), onSelect: lock },
        !S.local && { sep: true },
        !S.local && { label: web ? 'Sign out of this browser' : 'Sign out of this device', icon: 'action.sign-out', onSelect: () => { location.href = web ? 'new-device.html?state=web-return' : 'unlock.html?state=sign-out'; } }
      ], { label: 'Account', side: 'top' });
    }

    function scopeMenu(anchor) {
      menu(anchor, [
        { label: 'All items', icon: 'nav.all-items', count: count({ kind: 'all' }), checked: S.scope.kind === 'all', onSelect: () => setScope({ kind: 'all' }) },
        { label: 'Favourites', icon: 'nav.favourites', count: count({ kind: 'favourites' }), checked: S.scope.kind === 'favourites', onSelect: () => setScope({ kind: 'favourites' }) },
        { heading: 'Vaults' },
        ...D.vaults.map(vault => ({
          label: vault.name, tile: I.vaultTile(vault, 20), count: count({ kind: 'vault', id: vault.id }), hint: vault.shared ? `Shared with ${vault.shared} people` : null,
          checked: sameScope(S.scope, { kind: 'vault', id: vault.id }), onSelect: () => setScope({ kind: 'vault', id: vault.id })
        })),
        { sep: true },
        { label: 'New vault', icon: 'action.new-vault', onSelect: () => vaultDialog() }
      ], { label: 'Show items from' });
    }

    function vaultDialog(vault) {
      const draft = { name: vault?.name || '', icon: vault?.icon || VAULT_ICONS[0], color: vault?.color || 'blue' };
      const name = 'vault-' + (++seq);
      const preview = h('div', { class: 'cluster cluster--12' });
      const input = h('input', { id: name, class: 'input', type: 'text', value: draft.name, autofocus: true, placeholder: 'For example, Side project', oninput: e => { draft.name = e.target.value; e.target.removeAttribute('aria-invalid'); error.hidden = true; paint(); } });
      const error = h('p', { class: 'field__error', hidden: true }, icon('status.danger', 14), 'Give the vault a name.');
      const paint = () => preview.replaceChildren(tile({ glyph: draft.icon, color: draft.color, size: 40 }), h('span', { class: 't-title-sm truncate', text: draft.name || 'New vault' }));
      const group = (legend, list, key, render) => h('fieldset', { class: 'stack stack--8' }, h('legend', { class: 'field__label', text: legend }),
        h('div', { class: 'swatches' }, list.map(value => h('label', { class: 'swatch' + (key === 'color' ? ' swatch--color' : ''), 'data-color': key === 'color' ? value : null },
          h('input', { type: 'radio', name: name + key, 'aria-label': value.replace('vault.', ''), checked: draft[key] === value, onchange: () => { draft[key] = value; paint(); } }), render?.(value)))));
      const save = () => {
        if (!draft.name.trim()) {
          input.setAttribute('aria-invalid', 'true');
          error.hidden = false;
          input.focus();
          return;
        }
        const id = vault?.id || 'vault-' + D.vaults.length;
        if (vault) Object.assign(vault, draft);
        else D.vaults.push({ id, ...draft });
        el.close();
        setScope({ kind: 'vault', id });
        announce(vault ? 'Vault updated' : 'Vault created');
      };
      paint();
      const el = dialog({
        title: vault ? 'Edit vault' : 'New vault',
        body: h('div', { class: 'stack stack--16' }, preview,
          h('div', { class: 'field' }, h('label', { class: 'field__label', for: name, text: 'Name' }), input, error),
          group('Icon', VAULT_ICONS, 'icon', value => icon(value, 16)),
          group('Colour', COLORS, 'color')),
        actions: [
          h('button', { type: 'button', class: 'btn', onclick: () => el.close(), text: 'Cancel' }),
          h('button', { type: 'button', class: 'btn btn--primary', onclick: save, text: vault ? 'Save' : 'Create vault' })
        ]
      });
      return el;
    }

    function typePicker(anchor, vaultId) {
      const listId = 'types-' + (++seq);
      const list = h('div', { id: listId, class: 'picker__list', role: 'listbox', 'aria-label': 'Item types' });
      const input = h('input', { class: 'input', type: 'text', role: 'combobox', 'aria-expanded': 'true', 'aria-controls': listId, 'aria-autocomplete': 'list', 'aria-label': 'Search item types', placeholder: 'Search types', autofocus: true, autocomplete: 'off' });
      let options = [], active = 0, handle;
      const choose = id => {
        handle.close();
        guard(() => openForm({ kind: 'new', type: id, vault: vaultId || (S.scope.kind === 'vault' ? S.scope.id : 'personal') }));
      };
      const paint = () => {
        const q = input.value.trim().toLowerCase();
        const ids = Object.keys(D.types).filter(id => D.types[id].label.toLowerCase().includes(q));
        let group;
        list.replaceChildren();
        options = ids.map((id, index) => {
          const type = D.types[id];
          if (!q && type.group !== group) list.append(h('div', { class: 'menu__label', role: 'presentation', text: group = type.group }));
          const option = h('div', { id: `${listId}-${id}`, class: 'picker__option' + (index === active ? ' is-active' : ''), role: 'option', 'aria-selected': String(index === active), onclick: () => choose(id) },
            tile({ glyph: type.icon, color: type.color, size: 20 }), h('span', { text: type.label }));
          list.append(option);
          return { id, option };
        });
        if (!ids.length) list.append(h('div', { class: 'picker__empty', text: `No item type matches "${input.value}". Custom types are created in Settings.` }));
        input.setAttribute('aria-activedescendant', options[active]?.option.id || '');
        options[active]?.option.scrollIntoView({ block: 'nearest' });
      };
      input.addEventListener('input', () => { active = 0; paint(); });
      input.addEventListener('keydown', event => {
        const next = { ArrowDown: active + 1, ArrowUp: active - 1, Home: 0, End: options.length - 1 }[event.key];
        if (next !== undefined && options.length) {
          event.preventDefault();
          active = (next + options.length) % options.length;
          paint();
        } else if (event.key === 'Enter' && options[active]) {
          event.preventDefault();
          choose(options[active].id);
        }
      });
      paint();
      handle = popover(anchor, [h('div', { class: 'picker__search' }, input), list], { class: 'picker', label: 'New item', align: anchor === newButton ? 'end' : 'start' });
      return handle;
    }

    function renderListHead() {
      const info = scopeInfo();
      const mode = sidebarMode();
      const clear = h('button', { type: 'button', class: 'icon-btn', 'aria-label': 'Clear search', hidden: !S.query, onclick: () => { S.query = ''; renderListHead(); renderRows(); searchInput.focus(); } }, icon('action.close', 14));
      const hint = h('span', { class: 'kbd', 'aria-hidden': 'true', hidden: Boolean(S.query) || touch, text: MOD + 'F' });
      searchInput = h('input', {
        type: 'text', role: 'searchbox', 'aria-label': 'Search ' + info.label, placeholder: 'Search ' + (S.scope.kind === 'all' ? 'all items' : info.label), value: S.query, autocomplete: 'off', spellcheck: 'false',
        oninput: event => { S.query = event.target.value; clear.hidden = !S.query; hint.hidden = Boolean(S.query) || touch; renderRows(); },
        onkeydown: event => {
          if (event.key === 'ArrowDown') { event.preventDefault(); listEl.focus(); }
          else if (event.key === 'Escape' && S.query) { event.preventDefault(); clear.click(); }
        }
      });
      newButton = h('button', { type: 'button', class: 'btn btn--primary', 'aria-haspopup': 'dialog', 'aria-expanded': 'false', 'aria-keyshortcuts': web ? key('newItem') : 'Control+N Meta+N', onclick: event => typePicker(event.currentTarget) }, icon('action.add', glyph), 'New item');
      const sortLabel = SORTS.find(([id]) => id === S.sort)[1];
      listHead.replaceChildren(
        h('div', { class: 'list-pane__head' },
          mode === 'drawer' && h('button', { type: 'button', class: 'icon-btn', 'aria-label': 'Open sidebar', onclick: () => setDrawer(true) }, icon('action.menu', glyph)),
          h('h1', { class: 'grow cluster' },
            h('button', { type: 'button', class: 'switcher', 'aria-haspopup': 'menu', 'aria-expanded': 'false', onclick: event => scopeMenu(event.currentTarget) }, info.glyph, h('span', { class: 'truncate', text: info.label }), icon('chevron.updown', 14))),
          newButton),
        h('div', { class: 'list-pane__tools' },
          S.offline && h('div', { class: 'banner status--neutral', role: 'status' }, icon('state.offline'), h('span', { text: 'Offline. Changes are saved on this device and sync when you reconnect.' })),
          S.maintenance && h('div', { class: 'banner status--warning', role: 'status' }, icon('nav.maintenance'),
            h('span', { class: 'stack stack--4' },
              h('span', null, h('strong', { text: `${D.account.server} is in maintenance.` }), web ? ' You can read your vault. Nothing can be saved until it ends.' : ' You can read and sync down. Changes you make stay on this device and are sent when it ends.'),
              h('span', { class: 'c-secondary', text: `From the server's admin: “${S.maintenance}”` }))),
          opts.notices?.(),
          h('div', { class: 'input-box' }, icon('action.search'), searchInput, clear, hint),
          h('div', { class: 'list-pane__filters' },
            h('button', { type: 'button', class: 'btn btn--quiet', 'aria-haspopup': 'menu', 'aria-expanded': 'false', onclick: event => typeMenu(event.currentTarget) }, icon('action.filter', 14), S.type ? D.types[S.type].label : 'All types'),
            h('button', { type: 'button', class: 'btn btn--quiet', 'aria-haspopup': 'menu', 'aria-expanded': 'false', onclick: event => sortMenu(event.currentTarget) }, icon('action.sort', 14), sortLabel),
            h('span', { class: 'grow' }),
            h('span', { class: 'count', id: 'list-count' }))));
    }

    function typeMenu(anchor) {
      const present = Object.keys(D.types).filter(id => S.items.some(item => inScope(item) && item.type === id));
      menu(anchor, [
        { label: 'All types', checked: !S.type, onSelect: () => { S.type = null; renderListHead(); renderRows(); } },
        { sep: true },
        ...present.map(id => ({ label: D.types[id].label, icon: D.types[id].icon, checked: S.type === id, count: S.items.filter(item => inScope(item) && item.type === id).length, onSelect: () => { S.type = id; renderListHead(); renderRows(); } }))
      ], { label: 'Filter by type' });
    }

    function sortMenu(anchor) {
      menu(anchor, SORTS.map(([id, label]) => ({ label, checked: S.sort === id, onSelect: () => { S.sort = id; renderListHead(); renderRows(); } })), { label: 'Sort by' });
    }

    function emptyState(title, text, actions) {
      return h('div', { class: 'empty' }, h('p', { class: 'empty__title', text: title }), text && h('p', { text }), actions && h('div', { class: 'cluster cluster--wrap' }, actions));
    }

    function renderRows() {
      const list = visible();
      const multi = S.checked.size > 0;
      const info = scopeInfo();
      listEl.replaceChildren();
      emptyEl.replaceChildren();
      listEl.hidden = !list.length || S.loading;
      listEl.toggleAttribute('data-multi', multi);
      listEl.setAttribute('aria-multiselectable', String(multi));
      const counter = listHead.querySelector('#list-count');
      if (counter) counter.textContent = S.loading ? '' : multi ? `${S.checked.size} selected` : `${list.length} ${list.length === 1 ? 'item' : 'items'}`;

      if (S.loading) {
        emptyEl.append(h('div', { role: 'status', 'aria-label': 'Loading items' }, Array.from({ length: 9 }, (_, index) => h('div', { class: 'skeleton-row' },
          h('div', { class: 'skeleton', style: 'width:28px;height:28px' }),
          h('div', { class: 'stack stack--4 grow' }, h('div', { class: 'skeleton', style: `width:${[56, 40, 64, 48, 36, 60, 44, 52, 40][index]}%;height:12px` }), h('div', { class: 'skeleton', style: `width:${[36, 52, 40, 30, 48, 34, 56, 38, 44][index]}%;height:8px` }))))));
        return;
      }

      if (!list.length) {
        const newHere = h('button', { type: 'button', class: 'btn btn--primary', onclick: event => typePicker(event.currentTarget) }, icon('action.add'), 'New item');
        if (S.query) emptyEl.append(emptyState(`No items match "${S.query}".`, S.type || S.scope.kind !== 'all' ? `Searched ${S.type ? D.types[S.type].label.toLowerCase() + ' items in ' : ''}${info.label}.` : 'Search looks at titles, usernames, websites, types and tags.', [
          h('button', { type: 'button', class: 'btn', onclick: () => { S.query = ''; renderListHead(); renderRows(); searchInput.focus(); }, text: 'Clear search' }),
          (S.type || S.scope.kind !== 'all') && h('button', { type: 'button', class: 'btn btn--ghost', onclick: () => { S.type = null; S.scope = { kind: 'all' }; render(); searchInput.focus(); }, text: 'Search all items' })
        ]));
        else if (S.scope.kind === 'trash') emptyEl.append(h('div', { class: 'proto-note', style: 'margin:var(--space-16)' }, h('strong', { text: 'Trash' }), h('span', { text: 'Trash and restore are designed with item history in a later task.' })));
        else if (S.scope.kind === 'favourites') emptyEl.append(emptyState('No favourites yet.', 'Mark an item with the star to keep it here.'));
        else if (!S.items.length) emptyEl.append(emptyState('Your vault is empty.', 'Add your first item, or bring your items from another password manager.', [newHere, h('a', { class: 'btn', href: 'onboarding.html?state=import' + location.search.replace(/^\?/, '&').replace(/&state=[^&]*/, '') }, icon('action.import'), 'Import items')]));
        else emptyEl.append(emptyState(`${info.label} has no ${S.type ? D.types[S.type].label.toLowerCase() + ' ' : ''}items.`, null, [newHere]));
        return;
      }

      let group, name;
      for (const item of list) {
        if (groupOf(item) !== name) {
          name = groupOf(item);
          const id = 'group-' + (++seq);
          group = h('div', { role: 'group', 'aria-labelledby': id }, h('div', { id, class: 'group-head', role: 'presentation', text: name }));
          listEl.append(group);
        }
        const row = I.row(item, { selected: multi ? S.checked.has(item.id) : item.id === S.active, tileSize: 28 });
        row.classList.toggle('is-active', item.id === S.cursor);
        group.append(row);
      }
      if (rowEl(S.cursor)) listEl.setAttribute('aria-activedescendant', 'item-' + S.cursor);
      else listEl.removeAttribute('aria-activedescendant');
    }

    function select(id, { open = true } = {}) {
      guard(() => {
        S.checked.clear();
        S.active = S.cursor = id;
        S.view = { kind: 'item' };
        if (open) root.dataset.stack = 'detail';
        renderRows();
        renderDetail();
        rowEl(id)?.scrollIntoView({ block: 'nearest' });
      });
    }

    function toggleCheck(id) {
      if (!S.checked.size && S.active && S.active !== id) S.checked.add(S.active);
      if (S.checked.has(id)) S.checked.delete(id);
      else S.checked.add(id);
      S.cursor = id;
      S.view = { kind: S.checked.size ? 'bulk' : 'item' };
      renderRows();
      renderDetail();
    }

    function checkRange(from, to) {
      const ids = visible().map(item => item.id);
      const [a, b] = [ids.indexOf(from), ids.indexOf(to)].sort((x, y) => x - y);
      ids.slice(a, b + 1).forEach(id => S.checked.add(id));
      S.cursor = to;
      S.view = { kind: 'bulk' };
      renderRows();
      renderDetail();
    }

    function clearChecks() {
      S.checked.clear();
      S.view = { kind: 'item' };
      renderRows();
      renderDetail();
    }

    function moveMenu(anchor, ids) {
      menu(anchor, D.vaults.map(vault => ({
        label: vault.name, tile: I.vaultTile(vault, 20), onSelect: () => {
          ids.forEach(id => { itemById(id).vault = vault.id; });
          S.checked.clear();
          S.view = { kind: 'item' };
          render();
          announce(`${ids.length === 1 ? 'Item' : ids.length + ' items'} moved to ${vault.name}`);
        }
      })), { label: 'Move to vault' });
    }

    function trash(ids) {
      S.items = S.items.filter(item => !ids.includes(item.id));
      D.trash += ids.length;
      S.checked.clear();
      S.active = S.cursor = visible()[0]?.id || null;
      S.view = { kind: 'item' };
      render();
      announce(`${ids.length === 1 ? 'Item' : ids.length + ' items'} moved to trash`);
    }

    function itemMenu(anchor, id) {
      const ids = S.checked.has(id) ? [...S.checked] : [id];
      const item = itemById(id);
      const sub = () => rowEl(id)?.querySelector('.row__sub');
      const moveAnchor = anchor.getBoundingClientRect ? anchor : { ...anchor };
      if (ids.length > 1) {
        return menu(anchor, [
          { label: `Move ${ids.length} items to vault`, icon: 'action.move', onSelect: () => moveMenu(moveAnchor, ids) },
          { sep: true },
          { label: `Move ${ids.length} items to trash`, icon: 'action.delete', danger: true, onSelect: () => trash(ids) }
        ], { label: `${ids.length} items` });
      }
      const has = type => I.field(item, type);
      return menu(anchor, [
        has('text') && item.type === 'login' && { label: 'Copy username', icon: 'field.username', kbd: MOD + 'B', onSelect: () => flash(sub(), 'Username copied') },
        has('secret') && { label: 'Copy password', icon: 'action.copy', kbd: MOD + 'C', onSelect: () => flash(sub(), 'Password copied') },
        has('totp') && { label: 'Copy one-time code', icon: 'field.totp', kbd: key('totp'), onSelect: () => flash(sub(), 'One-time code copied') },
        has('url') && { label: 'Open website', icon: 'action.open' },
        { sep: true },
        { label: 'Edit', icon: 'action.edit', kbd: MOD + 'E', onSelect: () => guard(() => openForm({ kind: 'edit', type: item.type, item, vault: item.vault })) },
        { label: item.fav ? 'Remove from favourites' : 'Add to favourites', icon: 'action.favourite', onSelect: () => { item.fav = !item.fav; render(); } },
        { label: 'Move to vault', icon: 'action.move', onSelect: () => moveMenu(moveAnchor, [id]) },
        { label: 'Duplicate', icon: 'action.duplicate', onSelect: () => {
          const copy = { ...item, id: 'copy-' + (++seq), title: item.title + ' copy', modified: D.now, created: D.now, fav: false, versions: 1 };
          S.items.unshift(copy);
          select(copy.id, { open: false });
          renderSidebar();
        } },
        ...(opts.itemMenu?.(item) || []),
        { label: 'History', icon: 'action.history', onSelect: () => historyDialog(item) },
        { sep: true },
        { label: 'Move to trash', icon: 'action.delete', danger: true, onSelect: () => trash([id]) }
      ], { label: item.title });
    }

    function historyDialog(item) {
      const count = Math.min(item.versions, D.history.length);
      dialog({
        title: 'History',
        body: [
          h('p', { class: 'c-secondary t-body-sm', text: `${item.title} · ${item.versions} ${item.versions === 1 ? 'version' : 'versions'}` }),
          h('ol', { class: 'history' }, D.history.slice(D.history.length - count).map((entry, index) => h('li', null,
            h('div', { class: 'grow stack stack--4' }, h('span', { class: 't-title-sm', text: entry.what }), h('span', { class: 'c-secondary t-body-sm', text: `${entry.when} · ${entry.where}` })),
            index === 0 && h('span', { class: 'chip', text: 'Current' }))))
        ]
      });
    }

    function renderDetail() {
      const view = S.view;
      const narrow = S.layout === 'narrow';
      const back = narrow && h('button', { type: 'button', class: 'icon-btn', 'aria-label': 'Back to list', onclick: () => guard(() => { root.dataset.stack = 'list'; S.view = { kind: 'item' }; renderDetail(); listEl.focus(); }) }, icon('action.back', glyph));
      if (S.loading) {
        return detail.replaceChildren(h('div', { class: 'detail__head', role: 'status', 'aria-label': 'Loading item' },
          h('div', { class: 'skeleton', style: 'width:40px;height:40px' }),
          h('div', { class: 'stack stack--8 grow' }, h('div', { class: 'skeleton', style: 'width:220px;height:20px' }), h('div', { class: 'skeleton', style: 'width:140px;height:12px' }))),
          h('div', { class: 'detail__scroll' }, h('div', { class: 'detail__col' }, [72, 48, 56, 64].map(width => h('div', { class: 'field-row' }, h('div', { class: 'stack stack--8' }, h('div', { class: 'skeleton', style: 'width:64px;height:8px' }), h('div', { class: 'skeleton', style: `width:${width * 4}px;height:12px` })))))));
      }
      if (view.kind === 'new' || view.kind === 'edit') return opts.form?.(view, { detail, back, vaultPicker, addItem, cancel: closeForm, touch: dirty => { S.dirty = dirty !== false; } }) || renderForm(view, back);
      if (view.kind === 'bulk') {
        const ids = [...S.checked];
        return detail.replaceChildren(h('div', { class: 'bulk' },
          h('div', { class: 'cluster' }, back, h('h2', { class: 't-heading', text: `${ids.length} items selected` })),
          h('ul', { class: 'bulk__list' }, ids.slice(0, 6).map(id => h('li', null, I.itemTile(itemById(id)), h('span', { class: 'truncate', text: itemById(id).title }))),
            ids.length > 6 && h('li', { class: 'c-secondary', text: `and ${ids.length - 6} more` })),
          h('div', { class: 'cluster cluster--wrap' },
            h('button', { type: 'button', class: 'btn', 'aria-haspopup': 'menu', 'aria-expanded': 'false', onclick: event => moveMenu(event.currentTarget, ids) }, icon('action.move'), 'Move to vault'),
            h('button', { type: 'button', class: 'btn', onclick: () => trash(ids) }, icon('action.delete'), 'Move to trash'),
            h('button', { type: 'button', class: 'btn btn--ghost', onclick: clearChecks, text: 'Clear selection' }))));
      }
      const item = itemById(S.active);
      if (!item) return detail.replaceChildren(h('div', { class: 'detail__blank' }, S.items.length ? 'No item selected' : ''));
      const vault = I.vaultOf(item);
      const type = I.typeOf(item);
      const more = h('button', { type: 'button', class: 'icon-btn', 'aria-label': 'More actions', 'aria-haspopup': 'menu', 'aria-expanded': 'false', 'data-tip': 'end', onclick: event => itemMenu(event.currentTarget, item.id) }, icon('action.more', glyph));
      const star = icon('action.favourite', glyph);
      star.classList.add('icon--fillable');
      detail.replaceChildren(
        h('header', { class: 'detail__head' },
          back, I.itemTile(item, 40),
          h('div', { class: 'detail__titles' },
            h('h2', { class: 't-heading', text: item.title }),
            h('div', { class: 'detail__meta' },
              h('span', null, I.vaultTile(vault, 20), vault.name),
              h('span', { text: type.label }),
              vault.shared && h('span', null, icon('state.shared', 14), `Shared with ${vault.shared} people`),
              opts.detailMeta?.(item),
              item.status && status(item.status[0], item.status[1], true))),
          h('div', { class: 'cluster cluster--4' },
            h('button', { type: 'button', class: 'icon-btn', 'aria-label': 'Favourite', 'aria-pressed': String(Boolean(item.fav)), 'data-tip': '', onclick: () => { item.fav = !item.fav; renderRows(); renderSidebar(); renderDetail(); detail.querySelector('[aria-label="Favourite"]').focus(); } }, star),
            opts.headActions?.(item),
            h('button', { type: 'button', class: 'btn', onclick: () => openForm({ kind: 'edit', type: item.type, item, vault: item.vault }) }, icon('action.edit', glyph), 'Edit'),
            more)),
        h('div', { class: 'detail__scroll' }, h('div', { class: 'detail__col' },
          opts.detailBody?.(item) || I.sections(item),
          opts.detailExtra?.(item),
          h('footer', { class: 'detail__foot' },
            h('span', { text: 'Modified ' + I.formatDate(item.modified) }),
            h('span', { text: 'Created ' + I.formatDate(item.created, false) }),
            h('button', { type: 'button', class: 'btn btn--quiet', 'aria-haspopup': 'dialog', onclick: () => historyDialog(item) }, icon('action.history', 14), `History · ${item.versions} ${item.versions === 1 ? 'version' : 'versions'}`)))));
    }

    function openForm(view) {
      S.view = view;
      S.dirty = false;
      S.checked.clear();
      root.dataset.stack = 'detail';
      renderRows();
      renderDetail();
      detail.querySelector('input')?.focus();
    }

    function closeForm() {
      guard(() => {
        S.dirty = false;
        S.view = { kind: 'item' };
        if (!S.active) root.dataset.stack = 'list';
        renderDetail();
        detail.focus();
      });
    }

    function addItem(created) {
      S.dirty = false;
      S.items.unshift(created);
      S.scope = { kind: 'all' };
      S.query = '';
      S.type = null;
      render();
      select(created.id);
    }

    function vaultPicker(draft) {
      const button = h('button', { type: 'button', class: 'btn', 'aria-haspopup': 'menu', 'aria-expanded': 'false', onclick: () => menu(button, D.vaults.map(vault => ({ label: vault.name, tile: I.vaultTile(vault, 20), checked: draft.vault === vault.id, onSelect: () => { draft.vault = vault.id; S.dirty = true; paint(); } })), { label: 'Save in vault', align: 'end' }) });
      const paint = () => {
        const vault = D.vaults.find(v => v.id === draft.vault);
        button.replaceChildren(I.vaultTile(vault, 20), h('span', { class: 'truncate', text: vault.name }), icon('chevron.down', 14));
        button.setAttribute('aria-label', 'Vault: ' + vault.name);
      };
      paint();
      return button;
    }

    function labelled(label, control, { hint, error } = {}) {
      const target = control.matches?.('input, textarea, select') ? control : control.querySelector?.('input, textarea, select');
      const id = target?.id || 'input-' + (++seq);
      if (target) target.id = id;
      return h('div', { class: 'field' }, h('label', { class: 'field__label', for: target ? id : null, text: label }), control,
        hint && h('p', { class: 'field__hint', text: hint }),
        error && h('p', { class: 'field__error', hidden: true }, icon('status.danger', 14), h('span', { text: error })));
    }

    function hiddenInput(value = '', attrs = {}) {
      const id = 'hidden-' + (++seq);
      return h('div', { class: 'input-box' },
        h('input', { id, type: 'password', class: 't-secret', value, autocomplete: 'off', spellcheck: 'false', ...attrs }),
        h('button', { type: 'button', class: 'icon-btn', 'aria-label': 'Show value', 'aria-pressed': 'false', 'aria-controls': id, 'data-reveal': 'value' }, icon('action.reveal')));
    }

    function typedControl(type, value = '') {
      if (type === 'hidden') return hiddenInput(value);
      if (type === 'note') return h('textarea', { class: 'input', rows: 4, value });
      if (type === 'totp') return h('input', { class: 'input input--mono', type: 'text', value, placeholder: 'Setup key or otpauth:// link', autocomplete: 'off', spellcheck: 'false' });
      if (type === 'file') {
        const name = h('span', { text: 'No file chosen' });
        return h('div', { class: 'file-pick' }, h('button', { type: 'button', class: 'btn', onclick: () => { name.textContent = 'sample-file.pdf · 84 KB'; S.dirty = true; } }, icon('state.attachment'), 'Choose file'), name);
      }
      if (type === 'reference') {
        const button = h('button', { type: 'button', class: 'btn btn--start btn--block', 'aria-haspopup': 'menu', 'aria-expanded': 'false', onclick: () => menu(button, S.items.slice(0, 7).map(item => ({ label: item.title, tile: I.itemTile(item, 20), onSelect: () => { button.lastChild.textContent = item.title; S.dirty = true; } })), { label: 'Choose item' }) }, icon('field.reference'), h('span', { text: 'Choose item' }));
        return button;
      }
      const input = h('input', { class: 'input', type: { url: 'url', email: 'email', phone: 'tel', date: 'date' }[type] || 'text', value, placeholder: type === 'url' ? 'https://' : null, autocomplete: 'off', spellcheck: 'false' });
      return input;
    }

    function validateUrl(field) {
      const input = field.querySelector('input');
      const error = field.querySelector('.field__error');
      input.addEventListener('blur', () => {
        const bad = input.value.trim() !== '' && !/^https?:\/\/[^\s.]+\.[^\s]+$/.test(input.value.trim());
        input.toggleAttribute('aria-invalid', bad);
        if (bad) input.setAttribute('aria-invalid', 'true');
        error.hidden = !bad;
      });
      return field;
    }

    function renderForm(view, back) {
      const type = D.types[view.type];
      const item = view.item;
      const sample = view.sample;
      const draft = { vault: view.vault };
      const title = h('input', { class: 'input', type: 'text', value: item?.title || (sample ? 'Example Travel' : ''), autocomplete: 'off', required: true, 'aria-required': 'true' });
      const titleField = labelled('Title', title, { error: 'Give this item a title.' });
      const vaultButton = vaultPicker(draft);
      const body = h('form', { class: 'form', novalidate: true, oninput: () => { S.dirty = true; }, onsubmit: event => { event.preventDefault(); save(); } }, titleField);
      const customs = h('div', { class: 'stack stack--8' });

      const save = () => {
        if (!title.value.trim()) {
          title.setAttribute('aria-invalid', 'true');
          titleField.querySelector('.field__error').hidden = false;
          title.focus();
          return;
        }
        S.dirty = false;
        if (item) {
          item.title = title.value.trim();
          item.vault = draft.vault;
          item.modified = D.now;
          item.versions += 1;
          select(item.id);
        } else {
          addItem({ id: 'new-' + (++seq), type: view.type, title: title.value.trim(), sub: body.querySelector('[data-role="username"]')?.value || type.label, vault: draft.vault, modified: D.now, created: D.now, versions: 1, sections: [{ fields: [{ label: 'Title', type: 'text', value: title.value.trim() }] }] });
        }
        announce(`${type.label} saved`);
        detail.focus();
      };

      title.addEventListener('input', () => {
        if (!title.value.trim()) return;
        title.removeAttribute('aria-invalid');
        titleField.querySelector('.field__error').hidden = true;
      });

      function addCustom(kind, label = '', value = '') {
        const isSection = kind === 'section';
        const meta = D.fieldTypes.find(([id]) => id === kind);
        const row = h('div', { class: 'custom-field' + (isSection ? ' custom-field--section' : '') });
        const move = delta => {
          const sibling = delta < 0 ? row.previousElementSibling : row.nextElementSibling;
          if (!sibling) return;
          if (delta < 0) sibling.before(row);
          else sibling.after(row);
          S.dirty = true;
          handle.focus();
          announce(`Field moved ${delta < 0 ? 'up' : 'down'}`);
        };
        const handle = h('button', {
          type: 'button', class: 'icon-btn', 'aria-label': 'Reorder field. Use the up and down arrow keys', 'aria-haspopup': 'menu', 'aria-expanded': 'false',
          onkeydown: event => { if (event.key === 'ArrowUp' || event.key === 'ArrowDown') { event.preventDefault(); move(event.key === 'ArrowUp' ? -1 : 1); } },
          onclick: () => menu(handle, [{ label: 'Move up', icon: 'chevron.up', onSelect: () => move(-1) }, { label: 'Move down', icon: 'chevron.down', onSelect: () => move(1) }], { label: 'Reorder field' })
        }, icon('action.drag'));
        const remove = h('button', { type: 'button', class: 'icon-btn', 'aria-label': 'Remove field', 'data-tip': 'top-end', onclick: () => { row.remove(); S.dirty = true; addField.focus(); } }, icon('action.close'));
        if (isSection) row.append(handle, labelled('Section title', h('input', { class: 'input', type: 'text', value: label, placeholder: 'For example, Billing' })), remove);
        else row.append(handle,
          labelled('Label', h('input', { class: 'input', type: 'text', value: label, placeholder: meta[1] })),
          labelled(meta[1], typedControl(kind, value)), remove);
        customs.append(row);
        return row;
      }

      const addField = h('button', {
        type: 'button', class: 'btn', 'aria-haspopup': 'menu', 'aria-expanded': 'false',
        onclick: () => menu(addField, [
          { heading: 'Field type' },
          ...D.fieldTypes.map(([id, label, glyphName]) => ({ label, icon: glyphName, onSelect: () => { addCustom(id).querySelector('input')?.focus(); S.dirty = true; } })),
          { sep: true },
          { label: 'Section', icon: 'field.section', hint: 'A heading that groups the fields below it', onSelect: () => { addCustom('section').querySelector('input')?.focus(); S.dirty = true; } }
        ], { label: 'Add field' })
      }, icon('action.add'), 'Add field');

      if (view.type === 'login') {
        const strengthSlot = h('span');
        const passwordBox = hiddenInput(item ? 'Example-Only-Password-01' : sample ? 'meadow-quartz-otter-ember-41' : '', { 'data-role': 'password' });
        const password = passwordBox.querySelector('input');
        const rate = () => {
          const length = password.value.length;
          strengthSlot.replaceChildren(...(length ? [Kit.strength(length < 10 ? 1 : length < 14 ? 2 : length < 18 ? 3 : 4)] : []));
        };
        let generatorHandle;
        const generate = h('button', {
          type: 'button', class: 'btn btn--ghost', 'aria-haspopup': 'dialog', 'aria-expanded': 'false',
          onclick: () => {
            generatorHandle = popover(generate, Kit.generator({ onUse: value => { password.value = value; S.dirty = true; rate(); generatorHandle.close(); password.focus(); } }), { label: 'Password generator', align: 'end' });
          }
        }, icon('action.generate'), 'Generate');
        passwordBox.append(generate);
        password.addEventListener('input', rate);
        rate();

        const totpSlot = h('div');
        const paintTotp = open => {
          if (!open) {
            return totpSlot.replaceChildren(h('button', { type: 'button', class: 'btn', onclick: () => { paintTotp(true); totpSlot.querySelector('input').focus(); } }, icon('field.totp'), 'Add one-time code'));
          }
          const preview = h('div', { class: 'well cluster cluster--between', hidden: true }, Kit.totp(h('span', { 'data-totp': 7 })), h('span', { class: 'c-secondary t-body-sm', text: 'Preview. Check it against the site before saving.' }));
          const input = h('input', { class: 'input input--mono', type: 'text', value: sample || item ? 'otpauth://totp/Example?secret=SAMPLEKEY' : '', placeholder: 'Setup key or otpauth:// link', autocomplete: 'off', spellcheck: 'false', oninput: () => { preview.hidden = input.value.trim().length < 8; } });
          preview.hidden = input.value.trim().length < 8;
          totpSlot.replaceChildren(h('div', { class: 'stack stack--8' },
            h('div', { class: 'form__row' }, labelled('One-time code', input, { hint: 'Paste the setup key the site shows next to its QR code.' }),
              h('button', { type: 'button', class: 'icon-btn', 'aria-label': 'Remove one-time code', 'data-tip': 'top-end', style: 'margin-bottom:28px', onclick: () => { paintTotp(false); totpSlot.querySelector('button').focus(); } }, icon('action.close'))),
            preview));
        };
        paintTotp(Boolean(sample) || Boolean(item && I.field(item, 'totp')));

        const sites = h('div', { class: 'stack stack--8' });
        const addSite = (value = '') => {
          const field = validateUrl(labelled('Website', h('input', { class: 'input', type: 'url', value, placeholder: 'https://', autocomplete: 'off', spellcheck: 'false' }), { error: 'Enter a full address, for example https://example.com' }));
          const row = h('div', { class: 'form__row' }, field,
            h('button', { type: 'button', class: 'icon-btn', 'aria-label': 'Remove website', 'data-tip': 'top-end', onclick: () => { row.remove(); S.dirty = true; } }, icon('action.close')));
          sites.append(row);
          return row;
        };
        addSite(item ? I.field(item, 'url')?.value : sample ? 'https://travel.example.com/sign-in' : '');

        body.append(
          labelled('Username or email', h('input', { class: 'input', type: 'text', 'data-role': 'username', value: item?.sub || (sample ? 'mara.demo@example.com' : ''), autocomplete: 'off', spellcheck: 'false' })),
          h('div', { class: 'stack stack--4' }, labelled('Password', passwordBox), strengthSlot),
          totpSlot,
          sites,
          h('div', null, h('button', { type: 'button', class: 'btn btn--ghost', onclick: () => addSite().querySelector('input').focus() }, icon('action.add'), 'Add website')));
        if (sample) {
          addCustom('text', 'Membership number', '0000 1234');
          addCustom('hidden', 'Security answer', 'sample-answer-only');
          addCustom('date', 'Renews', '2027-06-01');
        }
      } else {
        for (const [label, kind] of D.templates[view.type]) body.append(labelled(label, typedControl(kind)));
      }

      body.append(h('h3', { class: 'section-head', text: 'Custom fields' }), customs, h('div', null, addField));
      if (view.type !== 'note') body.append(labelled('Note', h('textarea', { class: 'input', rows: 3, value: sample ? 'Sample item for the design prototype.' : '' })));

      detail.replaceChildren(
        h('header', { class: 'detail__head' },
          back, tile({ glyph: type.icon, color: type.color, size: 40 }),
          h('div', { class: 'detail__titles' },
            h('h2', { class: 't-heading', text: item ? `Edit ${item.title}` : `New ${type.label.replace(/^[A-Z](?=[a-z])/, c => c.toLowerCase())}` }),
            item && h('div', { class: 'detail__meta' }, h('span', { text: type.label }))),
          h('div', { class: 'cluster' }, vaultButton,
            h('button', { type: 'button', class: 'btn', onclick: closeForm, text: 'Cancel' }),
            h('button', { type: 'button', class: 'btn btn--primary', onclick: save, text: 'Save' }))),
        h('div', { class: 'detail__scroll' }, h('div', { class: 'detail__col' }, body)));
    }

    function applyLayout() {
      const mode = sidebarMode();
      root.dataset.layout = S.layout;
      root.dataset.sidebar = mode;
      if (mode !== 'drawer') setDrawer(false);
      const paged = Boolean(S.page);
      listPane.hidden = listSplit.hidden = detail.hidden = paged;
      pageEl.hidden = !paged;
      if (paged) pageEl.replaceChildren(S.page.body);
      renderSidebar();
      renderListHead();
    }

    function render() {
      applyLayout();
      renderRows();
      renderDetail();
    }

    listEl.addEventListener('click', event => {
      const row = event.target.closest('.row');
      if (!row) return;
      const id = row.dataset.id;
      if (event.target.closest('.row__check') || event.ctrlKey || event.metaKey) toggleCheck(id);
      else if (event.shiftKey && S.cursor) checkRange(S.cursor, id);
      else select(id);
    });

    listEl.addEventListener('contextmenu', event => {
      const row = event.target.closest('.row');
      if (!row) return;
      event.preventDefault();
      if (!S.checked.has(row.dataset.id) && !S.checked.size) select(row.dataset.id, { open: false });
      itemMenu({ x: event.clientX, y: event.clientY, focusTarget: listEl }, row.dataset.id);
    });

    listEl.addEventListener('focus', () => {
      if (!rowEl(S.cursor)) {
        S.cursor = visible()[0]?.id || null;
        renderRows();
      }
    });

    listEl.addEventListener('keydown', event => {
      const ids = visible().map(item => item.id);
      if (!ids.length) return;
      const at = Math.max(0, ids.indexOf(S.cursor));
      const mod = event.ctrlKey || event.metaKey;
      const to = { ArrowDown: at + 1, ArrowUp: at - 1, Home: 0, End: ids.length - 1 }[event.key];
      if (to !== undefined) {
        event.preventDefault();
        const id = ids[Math.max(0, Math.min(ids.length - 1, to))];
        if (event.shiftKey) {
          if (!S.checked.size && S.active) S.checked.add(S.active);
          S.checked.add(id);
          S.cursor = id;
          S.view = { kind: 'bulk' };
          renderRows();
          renderDetail();
        } else if (S.checked.size) {
          S.cursor = id;
          renderRows();
        } else {
          select(id, { open: false });
        }
        rowEl(id)?.scrollIntoView({ block: 'nearest' });
      } else if (event.key === ' ') {
        event.preventDefault();
        toggleCheck(ids[at]);
      } else if (event.key === 'Enter' && !S.checked.size) {
        event.preventDefault();
        select(ids[at]);
        detail.focus();
      } else if (event.key === 'Escape' && S.checked.size) {
        clearChecks();
      } else if (event.key === 'ContextMenu' || (event.shiftKey && event.key === 'F10')) {
        event.preventDefault();
        const row = rowEl(ids[at]);
        itemMenu({ focusTarget: listEl, getBoundingClientRect: () => { const r = row.getBoundingClientRect(); return { left: r.left + 40, right: r.left + 40, top: r.top, bottom: r.bottom - 8 }; } }, ids[at]);
      } else if (mod && event.key.toLowerCase() === 'a') {
        event.preventDefault();
        ids.forEach(id => S.checked.add(id));
        S.view = { kind: 'bulk' };
        renderRows();
        renderDetail();
      } else if (web && S.singleKeys && !mod && !event.altKey && event.key.toLowerCase() === 'n') {
        event.preventDefault();
        typePicker(newButton);
      } else if (web && S.singleKeys && !mod && !event.altKey && event.key.toLowerCase() === 'l') {
        if (event.timeStamp - lastL < 600) lock();
        lastL = event.timeStamp;
      } else if ((web && !event.altKey ? (mod && ['c', 'b'].includes(event.key.toLowerCase())) || (!mod && S.singleKeys && event.key.toLowerCase() === 't') : mod && ['c', 'b', 't'].includes(event.key.toLowerCase())) && !getSelection().toString()) {
        const item = itemById(ids[at]);
        const what = { c: ['secret', 'Password'], b: ['text', 'Username'], t: ['totp', 'One-time code'] }[event.key.toLowerCase()];
        if (I.field(item, what[0])) {
          event.preventDefault();
          flash(rowEl(item.id).querySelector('.row__sub'), what[1] + ' copied');
        }
      }
    });

    root.addEventListener('keydown', event => {
      const mod = event.ctrlKey || event.metaKey;
      const typing = event.target.matches('input, textarea, select');
      if ((mod && event.key.toLowerCase() === 'f') || (event.key === '/' && !typing)) {
        event.preventDefault();
        if (S.page) setScope(S.scope);
        root.dataset.stack = 'list';
        searchInput.focus();
        searchInput.select();
      } else if (mod && !web && event.key.toLowerCase() === 'n') {
        event.preventDefault();
        typePicker(newButton);
      } else if (mod && event.key === '\\') {
        event.preventDefault();
        toggleSidebar();
      } else if (mod && event.key.toLowerCase() === 'e' && S.view.kind === 'item' && S.active) {
        event.preventDefault();
        const item = itemById(S.active);
        openForm({ kind: 'edit', type: item.type, item, vault: item.vault });
      } else if (event.key === 'F6') {
        event.preventDefault();
        const panes = [sidebar.querySelector('.nav-row[tabindex="0"]'), listEl.hidden ? searchInput : listEl, S.page ? pageEl : detail].filter(el => el && el.offsetParent !== null);
        const at = panes.findIndex(el => el === document.activeElement || el.contains(document.activeElement) || el.closest('.sidebar, .list-pane, .detail-pane, .vault__page')?.contains(document.activeElement));
        panes[(at + (event.shiftKey ? -1 : 1) + panes.length) % panes.length].focus();
      } else if (event.key === 'Escape' && root.dataset.drawer === 'open') {
        setDrawer(false);
      }
    });

    syncNav = Kit.roving(sidebar, '.nav-row');

    if (!touch) {
      Kit.splitter(sidebarSplit, {
        min: WIDTHS.sidebar[0], max: WIDTHS.sidebar[1], reset: WIDTHS.sidebar[2],
        get: () => S.collapsed ? WIDTHS.sidebar[0] : parseFloat(getComputedStyle(root).getPropertyValue('--sidebar-w')),
        set: value => root.style.setProperty('--sidebar-w', value + 'px'),
        collapse: force => toggleSidebar(force)
      });
      Kit.splitter(listSplit, {
        min: WIDTHS.list[0], max: WIDTHS.list[1], reset: WIDTHS.list[2],
        get: () => parseFloat(getComputedStyle(root).getPropertyValue('--list-w')),
        set: value => root.style.setProperty('--list-w', value + 'px')
      });
    } else {
      sidebarSplit.setAttribute('aria-hidden', 'true');
      listSplit.setAttribute('aria-hidden', 'true');
    }

    new ResizeObserver(([entry]) => {
      const width = entry.contentRect.width;
      const layout = width < 800 ? 'narrow' : width < 1100 ? 'medium' : 'wide';
      if (layout === S.layout) return;
      S.layout = layout;
      render();
    }).observe(root);

    function apply(state) {
      Object.assign(S, { items: D.items.slice(), scope: { kind: 'all' }, query: '', type: null, active: 'mail', cursor: 'mail', view: { kind: 'item' }, loading: false, offline: false, maintenance: null, dirty: false, collapsed: false, page: opts.page || null });
      S.checked.clear();
      document.querySelectorAll('.menu, .popover').forEach(el => el.hidePopover());
      document.querySelectorAll('dialog[open]').forEach(el => el.close());
      if (state === 'empty') Object.assign(S, { items: [], active: null, cursor: null });
      if (state === 'no-results') S.query = 'zebra crossing';
      if (state === 'loading') S.loading = true;
      if (state === 'offline') S.offline = true;
      if (state === 'maintenance') S.maintenance = 'We are upgrading the server and expect to be done by 17:00.';
      if (state === 'rail') S.collapsed = true;
      if (state === 'selection') { ['mail', 'forge', 'shop'].forEach(id => S.checked.add(id)); S.view = { kind: 'bulk' }; S.cursor = 'shop'; }
      if (state === 'new-login' || state === 'generator') S.view = { kind: 'new', type: 'login', vault: 'travel', sample: true };
      root.dataset.stack = S.view.kind === 'item' ? 'list' : 'detail';
      render();
      requestAnimationFrame(() => {
        if (state === 'type-picker') typePicker(newButton);
        if (state === 'new-vault') vaultDialog();
        if (state === 'history') historyDialog(itemById('mail'));
        if (state === 'context-menu') { select('bank', { open: false }); const r = rowEl('bank').getBoundingClientRect(); itemMenu({ x: r.left + 120, y: r.top + 24, focusTarget: listEl }, 'bank'); }
        if (state === 'generator') detail.querySelector('.input-box .btn').click();
        if (state === 'scope-menu') listHead.querySelector('.switcher').click();
      });
    }

    render();
    return { apply, showPage, setScope, select, openForm, refresh: renderDetail, get local() { return S.local; }, set local(on) { S.local = on; }, get singleKeys() { return S.singleKeys; }, set singleKeys(on) { S.singleKeys = on; renderListHead(); } };
  }

  window.Vault = { mount };
})();
