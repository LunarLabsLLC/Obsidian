(() => {
  const { h, icon, tile, status, strength } = Kit;
  const D = window.DEMO;
  const NOW = new Date(D.now);
  const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  let seq = 0;

  const vaultOf = item => D.vaults.find(vault => vault.id === item.vault);
  const typeOf = item => D.types[item.type];

  function itemTile(item, size = 28) {
    const type = typeOf(item);
    return item.type === 'login' ? tile({ text: item.title[0], size }) : tile({ glyph: type.icon, color: type.color, size });
  }

  function vaultTile(vault, size = 20) {
    return tile({ glyph: vault.icon, color: vault.color, size });
  }

  function formatDate(iso, withTime = true) {
    const d = new Date(iso);
    const date = `${d.getDate()} ${MONTHS[d.getMonth()]} ${d.getFullYear()}`;
    return withTime ? `${date}, ${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}` : date;
  }

  function recency(iso) {
    const then = new Date(iso);
    const days = (NOW - then) / 86400000;
    if (then.toDateString() === NOW.toDateString()) return 'Today';
    return days < 7 ? 'Last 7 days' : days < 30 ? 'Last 30 days' : then.getFullYear() === NOW.getFullYear() ? 'Earlier this year' : 'Older';
  }

  function marker(glyph, label, filled) {
    const svg = icon(glyph, 14);
    if (filled) svg.style.fill = 'currentColor';
    return h('span', { class: 'row__marker' }, svg, h('span', { class: 'sr-only', text: label }));
  }

  function markers(item) {
    return [
      item.status && h('span', { class: 'status status--' + item.status[0] }, icon('status.' + item.status[0], 14), h('span', { class: 'sr-only', text: item.status[1] })),
      vaultOf(item).shared && marker('state.shared', 'Shared'),
      item.attachments && marker('state.attachment', 'Has attachments'),
      item.fav && marker('action.favourite', 'Favourite', true)
    ];
  }

  function row(item, { sub = item.sub, selected = false, trailing, tag = 'div', role = 'option', tileSize = 28 } = {}) {
    return h(tag, { class: 'row', role, id: role === 'option' ? 'item-' + item.id : null, 'aria-selected': role === 'option' ? String(selected) : null, dataset: { id: item.id } },
      role === 'option' && h('span', { class: 'row__check', 'aria-hidden': 'true' }),
      itemTile(item, tileSize),
      h('span', { class: 'row__body' }, h('span', { class: 'row__title', text: item.title }), h('span', { class: 'row__sub ident', text: sub })),
      h('span', { class: 'row__meta' }, markers(item)),
      trailing);
  }

  function action(glyph, label, attrs = {}) {
    return h('button', { type: 'button', class: 'icon-btn', 'aria-label': label, 'data-tip': 'top', ...attrs }, icon(glyph));
  }

  function urlValue(value) {
    const url = new URL(value);
    return h('span', { class: 'ident' }, h('span', { class: 'url__rest', text: url.protocol + '//' }), url.host, h('span', { class: 'url__rest', text: url.pathname === '/' ? '' : url.pathname }));
  }

  function fieldRow(field) {
    const id = 'field-' + (++seq);
    const noun = field.label.toLowerCase();
    const copy = action('action.copy', 'Copy ' + noun, { 'data-copy': field.copyAs || field.label });
    let value, extra, actions = [copy], valueClass = 'field-row__value';
    if (field.type === 'secret') {
      value = h('span', { id, 'data-secret': field.value });
      Kit.setSecret(value, false);
      extra = field.strength && strength(field.strength);
      actions = [action('action.reveal', 'Show ' + noun, { 'aria-pressed': 'false', 'aria-controls': id, 'data-reveal': noun }), copy];
    } else if (field.type === 'totp') {
      value = Kit.totp(h('span', { 'data-totp': field.value }));
    } else if (field.type === 'url') {
      value = urlValue(field.value);
      actions = [action('action.open', 'Open ' + new URL(field.value).host), copy];
    } else if (field.type === 'note') {
      value = field.value;
      valueClass += ' field-row__value--note';
    } else if (field.type === 'file') {
      value = [icon('field.file', 14), h('span', { class: 'ident', text: field.value }), h('span', { class: 'count', text: field.meta })];
      actions = [action('action.download', 'Download ' + field.value)];
    } else if (field.type === 'reference') {
      value = h('button', { type: 'button', class: 'link-btn', text: field.value });
      actions = [];
    } else {
      value = h('span', { class: field.type === 'code' ? 't-code' : 'ident', text: field.value });
    }
    return h('div', { class: 'field-row' },
      h('dt', { class: 'field-row__label', text: field.label }),
      h('dd', { class: valueClass }, value, extra),
      h('dd', { class: 'field-row__actions' }, actions));
  }

  function sections(item) {
    return item.sections.map(section => h('section', null,
      section.title && h('h2', { class: 'section-head', text: section.title }),
      h('dl', { class: 'fields' }, section.fields.map(fieldRow))));
  }

  function matches(item, query) {
    const q = query.trim().toLowerCase();
    return !q || [item.title, item.sub, item.host, typeOf(item).label, ...(item.tags || [])].some(text => text && text.toLowerCase().includes(q));
  }

  function site(host) {
    return host.split('.').slice(-2).join('.');
  }

  function fillsOn(item, host) {
    return Boolean(item.host) && (item.match === 'exact' ? item.host === host : site(item.host) === site(host));
  }

  function field(item, type) {
    return item.sections.flatMap(section => section.fields).find(f => f.type === type);
  }

  window.Items = { vaultOf, typeOf, itemTile, vaultTile, formatDate, recency, row, fieldRow, sections, matches, field, markers, site, fillsOn };
})();
