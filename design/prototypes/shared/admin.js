(() => {
  const { h, icon, menu, dialog, status, announce } = Kit;
  let uid = 0;

  function mount(root, opts) {
    const side = h('nav', { class: 'admin__side', 'aria-label': opts.kind });
    const navEl = h('div', { class: 'admin__nav' });
    const scroll = h('div', { class: 'admin__scroll', tabindex: 0, role: 'region', 'aria-label': 'Page content' });
    const noticeEl = h('div');
    const menuButton = h('button', { type: 'button', class: 'icon-btn', 'aria-label': 'Open navigation', onclick: () => setDrawer(true) }, icon('action.menu'));
    const context = () => [opts.tile(), h('span', { class: 'admin__context-text' }, h('span', { class: 'admin__kind', text: opts.kind }), h('span', { class: 'admin__name ident', text: opts.name }))];
    const top = h('div', { class: 'admin__top' }, menuButton, context());
    const scrim = h('div', { class: 'admin__scrim', hidden: true, onclick: () => setDrawer(false) });
    const who = () => opts.viewer?.() || { name: window.DEMO.account.name, initials: window.DEMO.account.initials, role: opts.role };
    const accountEl = h('span', { class: 'account__who' });
    let current = null;

    root.classList.add('admin');
    side.append(
      h('div', { class: 'admin__context' }, context()),
      h('a', { class: 'nav-row admin__back', href: opts.back.href }, icon('action.back'), h('span', { class: 'nav-row__label', text: opts.back.label })),
      navEl,
      h('div', { class: 'admin__foot' }, h('div', { class: 'account' }, accountEl,
        h('a', { class: 'icon-btn', href: 'unlock.html', 'aria-label': 'Lock', 'data-tip': 'top-end' }, icon('action.lock')))));
    root.append(side, h('main', { class: 'admin__main' }, top, noticeEl, scroll), scrim);

    function setDrawer(open) {
      root.dataset.drawer = open ? 'open' : 'closed';
      scrim.hidden = !open;
      if (open) navEl.querySelector('.nav-row[aria-current="page"]')?.focus();
      else if (side.contains(document.activeElement)) menuButton.focus();
    }

    function renderNav() {
      const viewer = who();
      accountEl.replaceChildren(h('span', { class: 'avatar', 'aria-hidden': 'true', text: viewer.initials }),
        h('span', { class: 'account__text' }, h('span', { class: 'account__name', text: viewer.name }), h('span', { class: 'account__sync', text: viewer.role })));
      navEl.replaceChildren(...opts.nav.filter(entry => !entry.hidden?.()).map(entry => entry.heading
        ? h('div', { class: 'nav-head' }, h('span', { text: entry.heading }))
        : h('button', { type: 'button', class: 'nav-row', 'aria-current': entry.id === current ? 'page' : null, onclick: () => go(entry.id) },
          icon(entry.icon), h('span', { class: 'nav-row__label', text: entry.label }),
          entry.count?.() ? h('span', { class: 'count', text: entry.count() }) : null)));
    }

    function refresh() {
      const at = scroll.scrollTop;
      renderNav();
      noticeEl.replaceChildren(...[opts.notice?.()].filter(Boolean));
      scroll.replaceChildren(opts.pages[current]());
      scroll.scrollTop = at;
    }

    function go(id, { focus = true } = {}) {
      document.querySelectorAll('dialog[open]').forEach(el => el.close());
      current = id;
      refresh();
      scroll.scrollTop = 0;
      if (root.dataset.drawer === 'open') setDrawer(false);
      if (focus) scroll.querySelector('h1')?.focus();
    }

    root.addEventListener('keydown', event => {
      if (event.key === 'Escape' && root.dataset.drawer === 'open') setDrawer(false);
    });

    new ResizeObserver(([entry]) => {
      const layout = entry.contentRect.width < 900 ? 'narrow' : 'wide';
      if (root.dataset.layout === layout) return;
      root.dataset.layout = layout;
      if (layout === 'wide') setDrawer(false);
    }).observe(root);

    return { go, refresh, get current() { return current; } };
  }

  function page({ title, lead, actions, text }, ...body) {
    return h('div', { class: 'apage' + (text ? ' apage--text' : '') },
      h('header', { class: 'apage__head' },
        h('div', { class: 'apage__titles' }, h('h1', { tabindex: -1, text: title }), lead && h('p', { class: 'apage__lead' }, lead)),
        actions && h('div', { class: 'apage__actions' }, actions)),
      body);
  }

  function section(title, { count, action, note } = {}, ...body) {
    const id = 'section-' + (++uid);
    return h('section', { class: 'asection', 'aria-labelledby': id },
      h('div', { class: 'asection__head' }, h('h2', { id, text: title }), count != null && h('span', { class: 'count', text: count }), action),
      body,
      note && h('p', { class: 'asection__note' }, note));
  }

  function dataTable(cfg) {
    const state = { rows: cfg.rows, sort: cfg.sort || null, dir: cfg.dir || 'ascending', selected: new Set() };
    const wrap = h('div', { class: 'table-wrap' });
    const noun = cfg.noun || 'rows';

    function ordered() {
      const column = cfg.columns.find(col => col.key === state.sort);
      if (!column) return state.rows;
      const value = column.sortValue || (row => row[column.key]);
      const sign = state.dir === 'ascending' ? 1 : -1;
      return state.rows.slice().sort((a, b) => {
        const x = value(a), y = value(b);
        return sign * (typeof x === 'number' && typeof y === 'number' ? x - y : String(x).localeCompare(String(y)));
      });
    }

    function changed() {
      for (const id of [...state.selected]) if (!state.rows.some(row => cfg.id(row) === id)) state.selected.delete(id);
      cfg.onSelection?.(state.selected);
    }

    function render() {
      const rows = ordered();
      const all = rows.length > 0 && rows.every(row => state.selected.has(cfg.id(row)));
      const some = rows.some(row => state.selected.has(cfg.id(row)));
      const headCheck = cfg.selectable && h('input', {
        type: 'checkbox', class: 'check', checked: all, 'aria-label': `Select all ${rows.length} ${noun}`,
        onchange: event => { rows.forEach(row => event.target.checked ? state.selected.add(cfg.id(row)) : state.selected.delete(cfg.id(row))); changed(); render(); }
      });
      if (headCheck) headCheck.indeterminate = some && !all;
      const cell = attrs => ({ class: attrs.cls || null, 'data-priority': attrs.priority || null });

      const head = h('thead', null, h('tr', null,
        cfg.selectable && h('th', { class: 'col-check', scope: 'col' }, headCheck),
        cfg.columns.map(col => h('th', { scope: 'col', ...cell(col), 'aria-sort': col.sortable ? (state.sort === col.key ? state.dir : 'none') : null },
          col.sortable
            ? h('button', {
              type: 'button', class: 'table__sort',
              onclick: () => {
                state.dir = state.sort === col.key && state.dir === 'ascending' ? 'descending' : 'ascending';
                state.sort = col.key;
                render();
                wrap.querySelector(`th[data-key="${col.key}"] button`)?.focus();
                announce(`Sorted by ${col.label}, ${state.dir}`);
              }
            }, col.label, icon(state.sort === col.key && state.dir === 'descending' ? 'sort.descending' : 'sort.ascending', 12))
            : col.label)),
        cfg.rowMenu && h('th', { class: 'col-menu', scope: 'col' }, h('span', { class: 'sr-only', text: 'Actions' }))));
      head.querySelectorAll('th').forEach((th, index) => { const col = cfg.columns[index - (cfg.selectable ? 1 : 0)]; if (col) th.dataset.key = col.key; });

      const body = h('tbody', null, rows.length ? rows.map(row => {
        const id = cfg.id(row);
        const name = cfg.name(row);
        const tr = h('tr', { 'data-selected': state.selected.has(id) ? '' : null, 'data-open': cfg.onOpen ? '' : null, dataset: { id } },
          cfg.selectable && h('td', { class: 'col-check' }, h('input', {
            type: 'checkbox', class: 'check', checked: state.selected.has(id), 'aria-label': 'Select ' + name,
            onchange: event => { event.target.checked ? state.selected.add(id) : state.selected.delete(id); changed(); render(); wrap.querySelector(`tr[data-id="${id}"] .check`)?.focus(); }
          })),
          cfg.columns.map(col => {
            const content = col.render ? col.render(row) : row[col.key];
            return h('td', cell(col), col.primary && cfg.onOpen
              ? h('div', { class: 'table__primary' }, col.lead?.(row), h('div', { class: 'table__lines' },
                h('button', { type: 'button', class: 'table__open', onclick: event => cfg.onOpen(row, event.currentTarget) }, content),
                col.sub && h('span', { class: 'table__sub ident', text: col.sub(row) })))
              : content);
          }),
          cfg.rowMenu && h('td', { class: 'col-menu' }, h('button', {
            type: 'button', class: 'icon-btn', 'aria-label': 'Actions for ' + name, 'aria-haspopup': 'menu', 'aria-expanded': 'false',
            onclick: event => menu(event.currentTarget, cfg.rowMenu(row), { label: 'Actions for ' + name, align: 'end' })
          }, icon('action.more'))));
        if (cfg.onOpen) tr.addEventListener('click', event => {
          if (event.target.closest('button, input, a, label')) return;
          cfg.onOpen(row, tr.querySelector('.table__open'));
        });
        return tr;
      }) : h('tr', { class: 'table__empty' }, h('td', { colspan: cfg.columns.length + (cfg.selectable ? 1 : 0) + (cfg.rowMenu ? 1 : 0) }, cfg.empty?.())));

      wrap.replaceChildren(h('table', { class: 'table' }, h('caption', { text: cfg.caption }), head, body));
    }

    render();
    return {
      el: wrap, state, render,
      setRows(rows) { state.rows = rows; changed(); render(); },
      clear() { state.selected.clear(); changed(); render(); }
    };
  }

  function filterButton({ label, value, options, onChange }) {
    const chosen = options.find(([id]) => id === value);
    return h('button', {
      type: 'button', class: 'btn', 'aria-haspopup': 'menu', 'aria-expanded': 'false', 'data-active': value === options[0][0] ? null : '',
      onclick: event => menu(event.currentTarget, options.map(([id, text]) => ({ label: text, checked: id === value, onSelect: () => onChange(id) })), { label })
    }, h('span', { class: 'c-secondary', text: label }), chosen[1], icon('chevron.down', 12));
  }

  function searchBox({ label, value, onInput }) {
    const input = h('input', { type: 'text', role: 'searchbox', 'aria-label': label, placeholder: label, value, autocomplete: 'off', spellcheck: 'false', oninput: event => onInput(event.target.value) });
    return h('div', { class: 'input-box' }, icon('action.search'), input);
  }

  function filterBar({ search, filters = [], count, onChange, extra }) {
    const slot = h('span', { class: 'filters__slot' });
    const countEl = h('span', { class: 'count filters__count', role: 'status' });
    const input = search && searchBox({ label: search.label, value: search.get(), onInput: value => { search.set(value); onChange(); paint(); } });

    function clear() {
      filters.forEach(filter => filter.set(filter.options[0][0]));
      if (search) { search.set(''); input.querySelector('input').value = ''; }
      onChange();
      paint();
      (input?.querySelector('input') || slot.querySelector('button'))?.focus();
    }

    function paint(focusKey) {
      const active = filters.some(filter => filter.get() !== filter.options[0][0]) || Boolean(search?.get());
      slot.replaceChildren(...filters.map(filter => {
        const button = filterButton({ label: filter.label, value: filter.get(), options: filter.options, onChange: value => { filter.set(value); onChange(); paint(filter.key); } });
        button.dataset.key = filter.key;
        return button;
      }), ...(active ? [h('button', { type: 'button', class: 'btn btn--quiet', onclick: clear, text: 'Clear filters' })] : []));
      countEl.textContent = count();
      if (focusKey) slot.querySelector(`[data-key="${focusKey}"]`)?.focus();
    }

    const el = h('div', { class: 'filters' }, input, slot, extra, countEl);
    paint();
    return { el, paint, clear };
  }

  function noResults(text, onClear) {
    return h('div', { class: 'empty' }, h('p', { class: 'empty__title', text }),
      onClear && h('div', null, h('button', { type: 'button', class: 'btn', onclick: onClear, text: 'Clear filters' })));
  }

  function drawer({ title, sub, lead, body, actions, onClose }) {
    const id = 'drawer-' + (++uid);
    const trigger = document.activeElement;
    const el = h('dialog', { class: 'drawer', 'aria-labelledby': id },
      h('div', { class: 'drawer__head' }, lead,
        h('div', { class: 'drawer__titles' }, h('h2', { id, tabindex: -1, text: title }), sub && h('p', { class: 'ident', text: sub })),
        h('button', { type: 'button', class: 'icon-btn', 'aria-label': 'Close', 'data-tip': 'end', onclick: () => el.close() }, icon('action.close'))),
      h('div', { class: 'drawer__body' }, body),
      actions && h('div', { class: 'drawer__foot' }, actions));
    el.addEventListener('close', () => {
      el.remove();
      onClose?.();
      if (trigger?.isConnected) trigger.focus();
    });
    el.addEventListener('click', event => { if (event.target === el) el.close(); });
    document.body.append(el);
    el.showModal();
    el.querySelector('h2').focus();
    return el;
  }

  function confirmTyped({ title, body, phrase, label, action, danger = true, onConfirm }) {
    const id = 'confirm-' + (++uid);
    const input = h('input', { id, class: 'input ident', type: 'text', autocomplete: 'off', spellcheck: 'false', autofocus: true, 'aria-describedby': id + '-error' });
    const error = h('p', { class: 'field__error', id: id + '-error', hidden: true, role: 'alert' }, icon('status.danger', 14), h('span', { text: `Type ${phrase} exactly to continue.` }));
    const el = dialog({
      title,
      body: h('form', {
        class: 'stack stack--12', id: id + '-form',
        onsubmit: event => {
          event.preventDefault();
          if (input.value.trim() !== phrase) {
            error.hidden = false;
            input.setAttribute('aria-invalid', 'true');
            return input.focus();
          }
          el.close();
          onConfirm();
        }
      }, body, h('div', { class: 'field' }, h('label', { class: 'field__label', for: id }, label, ' ', h('strong', { class: 'ident', text: phrase })), input, error)),
      actions: [
        h('button', { type: 'button', class: 'btn', onclick: () => el.close(), text: 'Cancel' }),
        h('button', { type: 'submit', form: id + '-form', class: 'btn ' + (danger ? 'btn--danger' : 'btn--primary'), text: action })
      ]
    });
    return el;
  }

  function confirm({ title, body, action, danger, onConfirm }) {
    const el = dialog({
      title, body,
      actions: [
        h('button', { type: 'button', class: 'btn', autofocus: true, onclick: () => el.close(), text: 'Cancel' }),
        h('button', { type: 'button', class: 'btn ' + (danger ? 'btn--danger' : 'btn--primary'), onclick: () => { el.close(); onConfirm(); }, text: action })
      ]
    });
    return el;
  }

  function meter(value, max, { text, label, inline } = {}) {
    const percent = max ? Math.round(value / max * 100) : 0;
    return h('span', { class: 'meter' + (inline ? ' meter--inline' : '') },
      h('span', { class: 'meter__bar', 'aria-hidden': 'true' }, h('span', { class: 'meter__fill', style: `width:${Math.min(100, percent)}%` })),
      h('span', { class: 'meter__text' }, h('span', { text: text || `${value} of ${max}` }), label && h('span', { text: label })));
  }

  function kv(rows) {
    return h('dl', { class: 'kv' }, rows.filter(Boolean).map(([label, value, source]) => h('div', null,
      h('dt', { text: label }), h('dd', null, value, source && h('span', { class: 'kv__source', text: source })))));
  }

  function enforce(kind) {
    const one = (which, text) => h('span', { class: 'enforce enforce--' + which }, icon('enforce.' + which, 16), text);
    return h('span', { class: 'enforce-set' },
      kind !== 'client' && one('server', 'Server-enforced'),
      kind !== 'server' && one('client', 'Client-applied'));
  }

  function sealed(title, text, action) {
    return h('div', { class: 'sealed', role: 'note' }, icon('state.unreadable'), h('div', null, h('strong', { text: title }), h('span', { text }), action));
  }

  function tabs(label, entries, value, onChange) {
    const list = h('div', { class: 'tabs', role: 'tablist', 'aria-label': label }, entries.map(([id, text]) => h('button', {
      type: 'button', role: 'tab', id: 'tab-' + id, 'aria-selected': String(id === value), 'aria-controls': 'tabpanel', tabindex: id === value ? 0 : -1, onclick: () => onChange(id), text
    })));
    list.addEventListener('keydown', event => {
      const all = [...list.children];
      const next = { ArrowRight: all.indexOf(document.activeElement) + 1, ArrowLeft: all.indexOf(document.activeElement) - 1, Home: 0, End: all.length - 1 }[event.key];
      if (next === undefined) return;
      event.preventDefault();
      all[(next + all.length) % all.length].click();
    });
    return list;
  }

  function secretValue({ name, set, changed, onReplace }) {
    const label = set ? status('success', 'Set') : status('neutral', 'Not set');
    return [label, changed && h('span', { class: 'kv__source', text: changed }),
      h('button', {
        type: 'button', class: 'btn', 'aria-label': (set ? 'Replace ' : 'Set ') + name,
        onclick: () => {
          const id = 'secret-' + (++uid);
          const input = h('input', { id, type: 'password', class: 't-secret', autocomplete: 'off', spellcheck: 'false', autofocus: true });
          const error = h('p', { class: 'field__error', hidden: true, role: 'alert' }, icon('status.danger', 14), h('span', { text: 'Enter the new value.' }));
          const el = dialog({
            title: (set ? 'Replace ' : 'Set ') + name,
            body: h('form', {
              class: 'stack stack--12', id: id + '-form',
              onsubmit: event => {
                event.preventDefault();
                if (!input.value) { error.hidden = false; input.setAttribute('aria-invalid', 'true'); return input.focus(); }
                el.close();
                onReplace();
              }
            },
            h('p', { class: 'c-secondary', text: set ? 'The stored value is never shown again, here or in logs. Saving a new one replaces it.' : 'Once saved, the value is never shown again, here or in logs.' }),
            h('div', { class: 'field' }, h('label', { class: 'field__label', for: id, text: 'New ' + name }),
              h('div', { class: 'input-box' }, input, h('button', { type: 'button', class: 'icon-btn', 'aria-label': 'Show what you typed', 'aria-pressed': 'false', 'aria-controls': id, 'data-reveal': 'what you typed' }, icon('action.reveal'))), error)),
            actions: [
              h('button', { type: 'button', class: 'btn', onclick: () => el.close(), text: 'Cancel' }),
              h('button', { type: 'submit', form: id + '-form', class: 'btn btn--primary', text: set ? 'Replace' : 'Save' })
            ]
          });
        }
      }, set ? 'Replace' : 'Set')];
  }

  window.Admin = { mount, page, section, dataTable, filterBar, filterButton, searchBox, noResults, drawer, confirmTyped, confirm, meter, kv, enforce, sealed, tabs, secretValue };
})();
