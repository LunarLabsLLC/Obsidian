(() => {
  const SVG_NS = 'http://www.w3.org/2000/svg';
  const root = document.documentElement;
  const params = new URLSearchParams(location.search);
  const bare = params.has('bare');
  const frozen = params.has('freeze');
  const APPEARANCE_KEY = 'obsidian-proto-appearance';
  const THEMES = [
    ['obsidian', 'Obsidian', 'dark', 'Cool charcoal, bone actions'],
    ['midnight', 'Midnight', 'dark', 'Deep navy, muted blue'],
    ['ebony', 'Ebony', 'dark', 'True black for OLED screens'],
    ['graphite', 'Graphite', 'dark', 'Dim neutral grey, softer contrast'],
    ['carbon', 'Carbon', 'dark', 'Warm dark grey'],
    ['glacier', 'Glacier', 'dark', 'Dim blue-grey, ice blue'],
    ['forest', 'Forest', 'dark', 'Green-black, pale sage'],
    ['high-contrast', 'High contrast', 'dark', 'Black and white, strongest contrast'],
    ['snow', 'Snow', 'light', 'Cool white, ink actions'],
    ['ivory', 'Ivory', 'light', 'Warm paper white'],
    ['slate', 'Slate', 'light', 'Blue-grey, reduced glare'],
    ['lavender', 'Lavender', 'light', 'White with soft violet'],
    ['rose', 'Rose', 'light', 'White with muted pink']
  ];
  const MODES = [['system', 'Match system', 'theme.system'], ['light', 'Light', 'theme.light'], ['dark', 'Dark', 'theme.dark'], ['schedule', 'Scheduled', 'state.pending']];
  const ACCENT_VARS = ['--color-accent-default', '--color-accent-hover', '--color-accent-pressed', '--color-text-on-accent', '--color-border-selected'];
  const ACCENT_RULE = { hover: [0.05, 0.9], pressed: [-0.07, 1], step: 0.01, maxShift: 0.25, range: [0.2, 0.95], boundary: 3, label: 4.5, selection: 3, status: 0.1 };
  const HEX = /^#[0-9a-f]{6}$/i;
  const DENSITIES = [['compact', 'Compact'], ['comfortable', 'Comfortable'], ['spacious', 'Spacious']];
  const FOCUSABLE = 'button:not([disabled]):not([tabindex="-1"]), [href], input:not([disabled]), select, textarea, [tabindex="0"]';
  const MASK = '•'.repeat(12);
  const WORDS = ['amber', 'anchor', 'basil', 'birch', 'canyon', 'cedar', 'cobalt', 'comet', 'copper', 'coral', 'delta', 'ember', 'fable', 'fern', 'flint', 'garnet', 'glacier', 'harbor', 'hazel', 'indigo', 'juniper', 'kelp', 'lantern', 'linen', 'maple', 'meadow', 'mesa', 'nimbus', 'oak', 'onyx', 'orbit', 'otter', 'pebble', 'pine', 'quartz', 'quill', 'raven', 'reef', 'saffron', 'sage', 'slate', 'spruce', 'summit', 'thistle', 'tundra', 'umber', 'willow', 'zephyr'];
  const STRENGTH = [['Weak', 'warning'], ['Fair', 'warning'], ['Good', 'success'], ['Strong', 'success']];
  const PLATFORMS = {
    macos: { label: 'macOS', device: 'MacBook (macOS)', biometric: 'Touch ID', glyph: 'state.biometric', prompt: 'Touch the Touch ID sensor.', confirmed: 'the Secure Enclave', store: "this device's keychain" },
    windows: { label: 'Windows', device: 'Laptop (Windows)', biometric: 'Windows Hello', glyph: 'state.face', prompt: 'Look at the camera or use the fingerprint reader.', store: "this device's keystore" },
    linux: { label: 'Linux', device: 'Laptop (Linux)', biometric: null, store: "this device's keystore" },
    ios: { label: 'iOS', device: 'iPhone', biometric: 'Face ID', glyph: 'state.face', prompt: 'Look at your iPhone.', confirmed: 'the Secure Enclave', store: "this device's keychain" },
    visionos: { label: 'visionOS', device: 'Vision Pro', biometric: 'Optic ID', glyph: 'state.face', prompt: 'Look at the display.', confirmed: 'the Secure Enclave', store: "this device's keychain" },
    android: { label: 'Android', device: 'Phone (Android)', biometric: 'fingerprint or face', glyph: 'state.biometric', prompt: 'Use your fingerprint or face.', confirmed: 'StrongBox', store: "this device's keystore" }
  };
  const stateListeners = [];
  let state = params.get('state');
  let seed = 20261202;
  let uid = 0;

  function h(tag, props, ...kids) {
    const el = document.createElement(tag);
    for (const [key, value] of Object.entries(props || {})) {
      if (value == null || value === false) continue;
      if (key === 'class') el.className = value;
      else if (key === 'text') el.textContent = value;
      else if (key === 'dataset') Object.assign(el.dataset, value);
      else if (key.startsWith('on')) el.addEventListener(key.slice(2), value);
      else if (key === 'value' || key === 'checked') el[key] = value;
      else el.setAttribute(key, value === true ? '' : value);
    }
    el.append(...kids.flat(Infinity).filter(kid => kid != null && kid !== false));
    return el;
  }

  function svg(tag, attrs) {
    const el = document.createElementNS(SVG_NS, tag);
    for (const [key, value] of Object.entries(attrs)) el.setAttribute(key, value);
    return el;
  }

  function icon(name, size = 16) {
    const nodes = window.OBSIDIAN_ICONS[name];
    if (!nodes) throw new Error('unknown icon ' + name);
    const set = window.OBSIDIAN_ICON_SET;
    size = Math.max(size, set.minSize || 0);
    const el = svg('svg', {
      class: 'icon', viewBox: '0 0 24 24', width: size, height: size, fill: 'none', stroke: 'currentColor',
      'stroke-width': set.strokeWidth || (size >= 24 ? 1.5 : size >= 20 ? 1.75 : 2), 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true'
    });
    el.style.width = el.style.height = size + 'px';
    for (const [tag, attrs] of nodes) el.append(svg(tag, attrs));
    return el;
  }

  function mark(size = 64) {
    const cut = window.OBSIDIAN_MARKS[size < 32 ? 'micro' : 'standard'];
    const el = svg('svg', { class: 'mark', viewBox: cut.viewBox, width: size, height: size, 'aria-hidden': 'true' });
    el.append(svg('path', { d: cut.d, fill: 'currentColor', 'fill-rule': 'evenodd' }));
    return el;
  }

  function hydrate(scope = document) {
    for (const el of scope.querySelectorAll('i[data-icon]')) el.replaceWith(icon(el.dataset.icon, Number(el.dataset.size) || 16));
    for (const el of scope.querySelectorAll('i[data-mark]')) el.replaceWith(mark(Number(el.dataset.mark) || 64));
    for (const el of scope.querySelectorAll('[data-secret]:not([data-ready])')) setSecret(el, false);
    for (const el of scope.querySelectorAll('[data-totp]:not([data-ready])')) totp(el);
    for (const el of scope.querySelectorAll('[data-strength]:not([data-ready])')) el.replaceWith(strength(Number(el.dataset.strength)));
  }

  function saved(key) {
    try { return localStorage.getItem(key); } catch { return null; }
  }

  function save(key, value) {
    try { localStorage.setItem(key, value); } catch {}
  }

  const lin = c => c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  const delin = c => c <= 0.0031308 ? 12.92 * c : 1.055 * c ** (1 / 2.4) - 0.055;
  const rgbOf = hex => [1, 3, 5].map(i => parseInt(hex.slice(i, i + 2), 16) / 255);

  function luminance(hex) {
    const [r, g, b] = rgbOf(hex).map(lin);
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  }

  function contrast(a, b) {
    const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
    return (hi + 0.05) / (lo + 0.05);
  }

  function oklabOf(hex) {
    const [r, g, b] = rgbOf(hex).map(lin);
    const l = Math.cbrt(0.4122214708 * r + 0.5363325363 * g + 0.0514459929 * b);
    const m = Math.cbrt(0.2119034982 * r + 0.6806995451 * g + 0.1073969566 * b);
    const s = Math.cbrt(0.0883024619 * r + 0.2817188376 * g + 0.6299787005 * b);
    return [0.2104542553 * l + 0.7936177850 * m - 0.0040720468 * s, 1.9779984951 * l - 2.4285922050 * m + 0.4505937099 * s, 0.0259040371 * l + 0.7827717662 * m - 0.8086757660 * s];
  }

  function oklchHex(L, C, hue) {
    const rad = hue * Math.PI / 180;
    let rgb;
    for (let i = 0, c = C; i < 60; i++, c *= 0.97) {
      const a = c * Math.cos(rad), b = c * Math.sin(rad);
      const l = (L + 0.3963377774 * a + 0.2158037573 * b) ** 3, m = (L - 0.1055613458 * a - 0.0638541728 * b) ** 3, s = (L - 0.0894841775 * a - 1.2914855480 * b) ** 3;
      rgb = [4.0767416621 * l - 3.3077115913 * m + 0.2309699292 * s, -1.2684380046 * l + 2.6097574011 * m - 0.3413193965 * s, -0.0041960863 * l - 0.7034186147 * m + 1.7076147010 * s];
      if (rgb.every(v => v >= -0.0005 && v <= 1.0005)) break;
    }
    return '#' + rgb.map(v => Math.round(delin(Math.min(1, Math.max(0, v))) * 255).toString(16).padStart(2, '0')).join('').toUpperCase();
  }

  function deltaE(a, b) {
    const x = oklabOf(a), y = oklabOf(b);
    return Math.hypot(x[0] - y[0], x[1] - y[1], x[2] - y[2]);
  }

  function fitAccent(pick, scope) {
    const css = getComputedStyle(scope);
    const token = name => css.getPropertyValue('--color-' + name).trim();
    const panes = ['canvas', 'surface', 'raised', 'overlay'].map(key => token('bg-' + key));
    const labels = [token('text-on-accent'), token('text-primary')];
    const solids = ['success', 'warning', 'danger', 'info'].map(name => [name, token(`status-${name}-solid`)]);
    const selected = token('bg-selected');
    const [L0, a0, b0] = oklabOf(pick);
    const C = Math.hypot(a0, b0), hue = Math.atan2(b0, a0) * 180 / Math.PI;
    const at = L => {
      const trio = [[0, 1], ACCENT_RULE.hover, ACCENT_RULE.pressed].map(([shift, scale]) => oklchHex(Math.min(1, Math.max(0, L + shift)), C * scale, hue));
      const label = contrast(labels[0], trio[0]) >= contrast(labels[1], trio[0]) ? labels[0] : labels[1];
      const near = solids.reduce((best, solid) => deltaE(trio[0], solid[1]) < deltaE(trio[0], best[1]) ? solid : best);
      const failed = Math.min(...panes.map(pane => contrast(trio[0], pane))) < ACCENT_RULE.boundary ? 'boundary'
        : Math.min(...trio.map(fill => contrast(label, fill))) < ACCENT_RULE.label ? 'label'
        : contrast(trio[0], selected) < ACCENT_RULE.selection ? 'boundary'
        : deltaE(trio[0], near[1]) < ACCENT_RULE.status ? near[0] : null;
      return { trio, label, failed };
    };
    const first = at(L0);
    if (!first.failed) return { outcome: 'used', shift: 0, ...first };
    const toward = polarityOf(scope.dataset.theme) === 'dark' ? 1 : -1;
    for (let k = 1; k <= Math.round(ACCENT_RULE.maxShift / ACCENT_RULE.step); k++) for (const sign of [toward, -toward]) {
      const L = L0 + sign * k * ACCENT_RULE.step;
      if (L < ACCENT_RULE.range[0] || L > ACCENT_RULE.range[1]) continue;
      const next = at(L);
      if (!next.failed) return { outcome: 'adjusted', shift: L - L0, ...next };
    }
    return { outcome: 'refused', failed: first.failed };
  }

  function paintAccent(el, pick) {
    for (const name of ACCENT_VARS) el.style.removeProperty(name);
    if (!HEX.test(pick || '') || el.dataset.theme === 'high-contrast') return null;
    const fit = fitAccent(pick, el);
    if (fit.outcome !== 'refused') [...fit.trio, fit.label, fit.trio[0]].forEach((value, i) => el.style.setProperty(ACCENT_VARS[i], value));
    return fit;
  }

  const themeOf = id => THEMES.find(theme => theme[0] === id);
  const polarityOf = id => themeOf(id)?.[2];
  const lightScheme = matchMedia('(prefers-color-scheme: light)');
  const moreContrast = matchMedia('(prefers-contrast: more)');
  const appearance = { mode: 'dark', light: 'snow', dark: 'obsidian', lightFrom: '07:00', darkFrom: '19:00', accent: '' };

  function minutes(text) {
    const [hours, mins] = text.split(':').map(Number);
    return hours * 60 + mins;
  }

  function polarityNow() {
    if (appearance.mode === 'light' || appearance.mode === 'dark') return appearance.mode;
    if (appearance.mode === 'system') return lightScheme.matches ? 'light' : 'dark';
    const date = new Date();
    const now = frozen ? 21 * 60 + 14 : date.getHours() * 60 + date.getMinutes();
    const from = minutes(appearance.lightFrom), until = minutes(appearance.darkFrom);
    return (from <= until ? now >= from && now < until : now >= from || now < until) ? 'light' : 'dark';
  }

  function resolvedTheme() {
    const follows = appearance.mode === 'system' || appearance.mode === 'schedule';
    return follows && moreContrast.matches ? 'high-contrast' : appearance[polarityNow()];
  }

  function currentTheme() {
    return root.dataset.theme;
  }

  function broadcast(target) {
    const frames = target ? [target] : [...document.querySelectorAll('iframe')].map(frame => frame.contentWindow);
    for (const frame of frames) frame?.postMessage({ obsidianProto: { theme: currentTheme(), accent: appearance.accent } }, '*');
  }

  function applyAppearance() {
    root.dataset.theme = resolvedTheme();
    paintAccent(root, appearance.accent);
    broadcast();
    document.dispatchEvent(new CustomEvent('kit:theme', { detail: currentTheme() }));
  }

  function setAppearance(patch, persist = true) {
    for (const [key, value] of Object.entries(patch)) {
      const valid = key === 'mode' ? MODES.some(mode => mode[0] === value)
        : key === 'light' || key === 'dark' ? polarityOf(value) === key
        : key === 'accent' ? value === '' || HEX.test(value) : /^\d\d:\d\d$/.test(value);
      if (valid) appearance[key] = value;
    }
    if (persist) save(APPEARANCE_KEY, JSON.stringify(appearance));
    applyAppearance();
  }

  function setTheme(name, persist = true) {
    setAppearance(name === 'system' ? { mode: 'system' } : { mode: polarityOf(name), [polarityOf(name)]: name }, persist);
  }

  function themePicker({ detail = false } = {}) {
    const name = id => themeOf(id)[1];
    const clock = key => new Date(2000, 0, 1, 0, minutes(appearance[key])).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
    const modes = MODES.map(([id, label, glyph]) => h('label', null,
      h('input', { type: 'radio', name: 'appearance-mode', value: id, onchange: () => setAppearance({ mode: id }) }), icon(glyph, 14), label));
    const time = (key, label) => h('label', { class: 'appearance__time' }, h('span', { text: label }),
      h('input', { type: 'time', class: 'input', value: appearance[key], onchange: event => setAppearance({ [key]: event.target.value }) }));
    const schedule = h('div', { class: 'appearance__schedule' }, time('lightFrom', 'Light from'), time('darkFrom', 'Dark from'),
      h('span', { class: 'c-secondary t-body-sm', text: 'Uses this device\'s clock. No location is read.' }));
    const now = h('p', { class: 'appearance__now', role: 'status' });
    const sides = ['light', 'dark'].map(side => {
      const id = 'appearance-' + side;
      const note = h('span', { class: 'appearance__use' });
      const cards = THEMES.filter(theme => theme[2] === side).map(([theme, label, , blurb]) => h('label', { class: 'theme-card' },
        h('input', { type: 'radio', name: 'theme-' + side, value: theme, onchange: () => {
          const fixed = appearance.mode === 'light' || appearance.mode === 'dark';
          setAppearance(fixed ? { mode: side, [side]: theme } : { [side]: theme });
          if (!fixed && polarityNow() !== side) announce(`${label} is used when the ${side} side is showing`);
        } }),
        h('span', { class: 'theme-card__frame', 'aria-hidden': 'true' }, h('span', { class: 'theme-preview', 'data-theme': theme },
          h('span', { class: 'theme-preview__side' }, h('i'), h('i'), h('i')),
          h('span', { class: 'theme-preview__main' }, h('i'), h('i'), h('i'), h('i'),
            h('span', { class: 'theme-preview__foot' }, ['success', 'warning', 'danger', 'info'].map(kind => icon('status.' + kind, 10)), h('b'))))),
        h('span', { class: 'theme-card__name' }, label, icon('action.confirm', 14)),
        detail && h('span', { class: 'theme-card__blurb', text: blurb })));
      return { side, note, cards, el: h('section', { class: 'appearance__group' },
        h('div', { class: 'appearance__head' }, h('h2', { id, text: side === 'light' ? 'Light theme' : 'Dark theme' }), note),
        h('div', { class: 'theme-grid', role: 'radiogroup', 'aria-labelledby': id }, cards)) };
    });

    const swatch = color => h('i', { style: `background:${color}` });
    const WHY = { label: 'text on it would be too faint', success: 'too close to the Success colour', warning: 'too close to the Warning colour', danger: 'too close to the Danger colour', info: 'too close to the Info colour' };
    const outcome = side => {
      const theme = currentTheme() === 'high-contrast' && polarityNow() === side ? 'high-contrast' : appearance[side];
      const probe = h('span', { 'data-theme': theme, hidden: true });
      el.append(probe);
      const fit = paintAccent(probe, appearance.accent);
      probe.remove();
      const dark = polarityOf(theme) === 'dark';
      const line = !fit ? status('neutral', 'Keeps its own colours')
        : fit.outcome === 'used' ? status('success', 'Used as picked')
        : fit.outcome === 'adjusted' ? status('info', `${fit.shift > 0 ? 'Lightened' : 'Darkened'} to stay readable`)
        : status('warning', `Not used: ${WHY[fit.failed] || (dark ? 'too dark to stand out' : 'too light to stand out')}`);
      return h('li', null, h('span', { class: 'appearance__fit-theme', text: name(theme) }),
        h('span', { class: 'appearance__swatches', 'aria-hidden': 'true' }, fit && [swatch(appearance.accent), fit.outcome === 'adjusted' && [icon('action.forward', 12), swatch(fit.trio[0])]]),
        line,
        fit?.outcome === 'refused' && h('span', { class: 'c-secondary', text: `${name(theme)} keeps its own accent.` }));
    };
    const custom = h('input', { type: 'checkbox', class: 'switch', role: 'switch', id: 'accent-custom', 'aria-describedby': 'accent-desc',
      onchange: () => setAppearance({ accent: custom.checked ? colour.value.toUpperCase() : '' }) });
    const colour = h('input', { type: 'color', class: 'appearance__colour', 'aria-label': 'Accent colour picker', value: '#7c5cff',
      oninput: () => setAppearance({ accent: colour.value.toUpperCase() }) });
    const hex = h('input', { type: 'text', class: 'input ident', id: 'accent-hex', maxlength: 7, spellcheck: 'false', autocomplete: 'off', 'aria-describedby': 'accent-hex-error',
      onchange: () => {
        const ok = HEX.test(hex.value.trim());
        hex.toggleAttribute('aria-invalid', !ok);
        hexError.hidden = ok;
        if (ok) setAppearance({ accent: hex.value.trim().toUpperCase() });
      } });
    const hexError = h('p', { class: 'field__error', id: 'accent-hex-error', hidden: true }, icon('status.danger', 14), h('span', { text: 'Use six hex digits after #, such as #7C5CFF.' }));
    const fits = h('ul', { class: 'appearance__fits', 'aria-label': 'How each theme uses this colour' });
    const pickRow = h('div', { class: 'appearance__pick' },
      h('div', { class: 'field' }, h('label', { class: 'field__label', for: 'accent-hex', text: 'Colour' }), h('div', { class: 'cluster' }, colour, hex), hexError),
      fits);
    const accent = detail && h('section', { class: 'appearance__group' },
      h('div', { class: 'appearance__head' }, h('h2', { text: 'Accent colour' })),
      h('div', { class: 'setting' }, icon('theme.contrast', 20),
        h('div', { class: 'setting__body' }, h('label', { class: 'setting__title', for: 'accent-custom', text: 'Use my own accent' }),
          h('span', { class: 'setting__desc', id: 'accent-desc', text: 'Colours primary buttons, switches and the selection marker. Links, focus rings and status colours stay as the theme sets them.' })),
        custom),
      pickRow);

    const el = h('div', { class: 'appearance' },
      h('div', { class: 'appearance__mode' },
        h('div', { class: 'segmented', role: 'radiogroup', 'aria-label': 'When to use light and dark' }, modes), now),
      schedule, sides.map(part => part.el), accent,
      detail && h('p', { class: 'c-secondary t-body-sm', text: 'Appearance is saved on this device and is not synced. The lock screen uses it too, so it is kept outside your vault.' }));

    const sync = () => {
      if (!el.isConnected) return document.removeEventListener('kit:theme', sync);
      const active = polarityNow(), shown = currentTheme();
      for (const label of modes) label.firstChild.checked = label.firstChild.value === appearance.mode;
      schedule.hidden = appearance.mode !== 'schedule';
      now.textContent = shown === 'high-contrast' && appearance[active] !== shown ? 'Showing High contrast because your system asks for more contrast.'
        : appearance.mode === 'system' ? `Showing ${name(shown)} because your system is set to ${active}.`
        : appearance.mode === 'schedule' ? `Showing ${name(shown)} until ${clock(active === 'dark' ? 'lightFrom' : 'darkFrom')}.`
        : `Showing ${name(shown)}.`;
      for (const part of sides) {
        const used = part.side === active;
        part.note.replaceChildren(...(used ? [icon('action.confirm', 12), 'In use now']
          : [appearance.mode === 'system' ? `Used when your system is ${part.side}`
            : appearance.mode === 'schedule' ? `Used from ${clock(part.side === 'light' ? 'lightFrom' : 'darkFrom')}`
            : `Not in use while the mode is ${active === 'dark' ? 'Dark' : 'Light'}`]));
        for (const card of part.cards) {
          card.firstChild.checked = card.firstChild.value === appearance[part.side];
          paintAccent(card.querySelector('.theme-preview'), appearance.accent);
        }
      }
      if (!accent) return;
      custom.checked = Boolean(appearance.accent);
      pickRow.hidden = !appearance.accent;
      if (appearance.accent) {
        colour.value = appearance.accent.toLowerCase();
        if (document.activeElement !== hex) hex.value = appearance.accent;
        fits.replaceChildren(outcome('light'), outcome('dark'));
      }
    };
    document.addEventListener('kit:theme', sync);
    requestAnimationFrame(sync);
    return el;
  }

  function setDensity(name) {
    root.dataset.density = name;
    document.dispatchEvent(new CustomEvent('kit:density', { detail: name }));
  }

  function setState(name) {
    state = name;
    const url = new URL(location.href);
    url.searchParams.set('state', name);
    history.replaceState(null, '', url);
    applyState();
  }

  function applyState() {
    for (const el of document.querySelectorAll('[data-when]')) el.hidden = !el.dataset.when.split(' ').includes(state);
    for (const fn of stateListeners) fn(state);
  }

  function platform() {
    const listed = (document.body?.dataset.platforms || '').split(' ').filter(Boolean);
    const id = PLATFORMS[params.get('platform')] ? params.get('platform') : listed[0] || 'macos';
    const info = PLATFORMS[id];
    return { id, ...info, keyStore: params.get('keystore') === 'confirmed' && info.confirmed ? info.confirmed : info.store };
  }

  function setPlatform(id) {
    params.set('platform', id);
    const url = new URL(location.href);
    url.searchParams.set('platform', id);
    history.replaceState(null, '', url);
    applyState();
  }

  function onState(fn) {
    stateListeners.push(fn);
    fn(state);
  }

  function protoSelect(label, options, value, onChange) {
    return h('label', null, h('span', { text: label }),
      h('select', { 'aria-label': label, onchange: e => onChange(e.target.value) }, options.map(([id, text]) => h('option', { value: id, selected: id === value, text }))));
  }

  function protoBar() {
    const body = document.body;
    const states = (body.dataset.states || '').split(',').filter(Boolean).map(pair => pair.split(':'));
    if (states.length && !states.some(([id]) => id === state)) state = states[0][0];
    if (!body.dataset.proto || bare) return;
    body.prepend(h('div', { class: 'proto-bar', role: 'region', 'aria-label': 'Prototype controls' },
      !location.pathname.endsWith('index.html') && h('a', { href: 'index.html' }, icon('action.back', 12), 'Prototypes'),
      h('span', { class: 'proto-bar__title', text: body.dataset.proto }),
      h('span', { class: 'grow' }),
      states.length > 1 && protoSelect('State', states, state, setState),
      body.dataset.densities && protoSelect('Density', DENSITIES.filter(([id]) => body.dataset.densities.includes(id)), root.dataset.density, setDensity),
      body.dataset.platforms && protoSelect('Platform', body.dataset.platforms.split(' ').map(id => [id, PLATFORMS[id].label]), platform().id, setPlatform),
      protoSelect('Theme', [...THEMES, ['system', 'System']], appearance.mode === 'system' ? 'system' : currentTheme(), setTheme)));
    const themeSelect = body.querySelector('.proto-bar select[aria-label="Theme"]');
    document.addEventListener('kit:theme', () => { themeSelect.value = appearance.mode === 'system' ? 'system' : currentTheme(); });
  }

  function announce(text) {
    let region = document.getElementById('kit-live');
    if (!region) {
      region = h('div', { id: 'kit-live', class: 'sr-only', role: 'status', 'aria-live': 'polite' });
      document.body.append(region);
    }
    region.textContent = '';
    requestAnimationFrame(() => { region.textContent = text; });
  }

  function place(el, anchor, { align = 'start', side = 'bottom', gap = 4 } = {}) {
    const rect = anchor.getBoundingClientRect ? anchor.getBoundingClientRect() : { left: anchor.x, right: anchor.x, top: anchor.y, bottom: anchor.y };
    const width = el.offsetWidth, height = el.offsetHeight, pad = 8;
    let left = side === 'right' ? rect.right + gap : align === 'end' ? rect.right - width : rect.left;
    let top = side === 'right' ? rect.top : side === 'top' ? rect.top - gap - height : rect.bottom + gap;
    if (side === 'bottom' && top + height > innerHeight - pad && rect.top - gap - height >= pad) top = rect.top - gap - height;
    if (side === 'right' && left + width > innerWidth - pad) left = rect.left - gap - width;
    el.style.left = Math.max(pad, Math.min(left, innerWidth - width - pad)) + 'px';
    el.style.top = Math.max(pad, Math.min(top, innerHeight - height - pad)) + 'px';
  }

  function overlay(el, anchor, opts) {
    const trigger = anchor.focusTarget || (anchor.focus ? anchor : null);
    const expandable = trigger?.hasAttribute('aria-haspopup') ? trigger : null;
    let hadFocus = false;
    (trigger?.closest('dialog') || document.querySelector('main') || document.body).append(el);
    el.showPopover();
    place(el, anchor, opts);
    expandable?.setAttribute('aria-expanded', 'true');
    el.addEventListener('beforetoggle', event => {
      if (event.newState === 'closed') hadFocus = el.contains(document.activeElement);
    });
    el.addEventListener('toggle', event => {
      if (event.newState !== 'closed') return;
      el.remove();
      expandable?.setAttribute('aria-expanded', 'false');
      if (hadFocus && (!document.activeElement || document.activeElement === document.body)) trigger?.focus();
      opts.onClose?.();
    });
    return { el, close: () => el.isConnected && el.hidePopover() };
  }

  function menu(anchor, items, opts = {}) {
    const el = h('div', { class: 'menu ' + (opts.class || ''), role: 'menu', popover: 'auto', 'aria-label': opts.label || 'Menu' });
    let handle;
    for (const item of items.filter(Boolean)) {
      if (item.sep) el.append(h('div', { class: 'menu__sep', role: 'separator' }));
      else if (item.heading) el.append(h('div', { class: 'menu__label', role: 'presentation', text: item.heading }));
      else {
        el.append(h('button', {
          type: 'button', tabindex: -1,
          class: 'menu__item' + (item.danger ? ' menu__item--danger' : ''),
          role: item.checked === undefined ? 'menuitem' : opts.multi ? 'menuitemcheckbox' : 'menuitemradio',
          'aria-checked': item.checked === undefined ? null : String(Boolean(item.checked)),
          'aria-disabled': item.disabled ? 'true' : null,
          onclick: () => {
            if (item.disabled) return;
            handle.close();
            item.onSelect?.();
          }
        },
        item.tile || (item.icon && icon(item.icon)),
        h('span', { class: 'menu__text' }, h('span', { class: 'truncate', text: item.label }), item.hint && h('span', { class: 'menu__hint', text: item.hint })),
        item.count != null && h('span', { class: 'count', text: item.count }),
        item.kbd && h('span', { class: 'menu__kbd', text: item.kbd }),
        item.checked !== undefined && h('span', { class: 'menu__check' }, icon('action.confirm'))));
      }
    }
    const entries = () => [...el.querySelectorAll('.menu__item')];
    el.addEventListener('keydown', event => {
      const list = entries();
      const index = list.indexOf(document.activeElement);
      const move = { ArrowDown: index + 1, ArrowUp: index - 1, Home: 0, End: list.length - 1 }[event.key];
      if (move !== undefined) {
        event.preventDefault();
        list[(move + list.length) % list.length].focus();
      } else if (event.key === 'Tab') {
        event.preventDefault();
        handle.close();
      } else if (event.key.length === 1 && !event.ctrlKey && !event.metaKey) {
        const hit = list.find((entry, i) => i > index && entry.textContent.toLowerCase().startsWith(event.key.toLowerCase()))
          || list.find(entry => entry.textContent.toLowerCase().startsWith(event.key.toLowerCase()));
        hit?.focus();
      }
    });
    handle = overlay(el, anchor, opts);
    (entries().find(entry => entry.getAttribute('aria-checked') === 'true') || entries()[0])?.focus();
    return handle;
  }

  function popover(anchor, content, opts = {}) {
    const el = h('div', { class: 'popover ' + (opts.class || ''), role: 'dialog', popover: 'auto', 'aria-label': opts.label }, content);
    const handle = overlay(el, anchor, opts);
    (el.querySelector('[autofocus]') || el.querySelector(FOCUSABLE))?.focus();
    return handle;
  }

  function dialog({ title, body, actions, onClose, wide }) {
    const id = 'dialog-' + (++uid);
    const el = h('dialog', { class: 'dialog' + (wide ? ' dialog--wide' : ''), 'aria-labelledby': id },
      h('div', { class: 'dialog__head' },
        h('h2', { id, class: 't-title', text: title }),
        h('button', { type: 'button', class: 'icon-btn', 'aria-label': 'Close', 'data-tip': 'end', onclick: () => el.close() }, icon('action.close'))),
      h('div', { class: 'dialog__body' }, body),
      actions && h('div', { class: 'dialog__foot' }, actions));
    el.addEventListener('close', () => {
      el.remove();
      onClose?.(el.returnValue);
    });
    document.body.append(el);
    el.showModal();
    const scroller = el.querySelector('.dialog__body');
    if (scroller.scrollHeight > scroller.clientHeight) scroller.tabIndex = 0;
    (el.querySelector('[autofocus]') || el.querySelector(`.dialog__body :is(${FOCUSABLE})`) || el.querySelector('.dialog__foot .btn--primary'))?.focus();
    return el;
  }

  function secretRuns(value) {
    const kind = ch => /\d/.test(ch) ? 'secret__digit' : /[A-Za-z\s]/.test(ch) ? '' : 'secret__symbol';
    const runs = [];
    for (const ch of value) {
      const last = runs[runs.length - 1];
      if (last && last.kind === kind(ch)) last.text += ch;
      else runs.push({ kind: kind(ch), text: ch });
    }
    return runs.map(run => h('span', { class: run.kind || null, text: run.text }));
  }

  function setSecret(el, shown) {
    el.dataset.ready = '1';
    el.classList.add('secret');
    el.classList.toggle('secret--masked', !shown);
    el.replaceChildren(...(shown ? secretRuns(el.dataset.secret) : [h('span', { 'aria-hidden': 'true', text: MASK }), h('span', { class: 'sr-only', text: 'Hidden' })]));
  }

  function toggleReveal(button) {
    const target = document.getElementById(button.getAttribute('aria-controls'));
    const shown = button.getAttribute('aria-pressed') !== 'true';
    const noun = button.dataset.reveal || 'value';
    button.setAttribute('aria-pressed', String(shown));
    button.setAttribute('aria-label', (shown ? 'Hide ' : 'Show ') + noun);
    button.querySelector('svg').replaceWith(icon(shown ? 'action.conceal' : 'action.reveal', Number(button.dataset.size) || 16));
    if (target.matches('input')) target.type = shown ? 'text' : 'password';
    else setSecret(target, shown);
  }

  function confirmCopy(button) {
    if (button.dataset.copied) return;
    const label = button.getAttribute('aria-label');
    const text = button.querySelector('.btn__label');
    const before = text?.textContent;
    const glyph = button.querySelector('svg');
    const size = glyph ? Number(glyph.getAttribute('width')) : 16;
    button.dataset.copied = '1';
    glyph?.replaceWith(icon('action.confirm', size));
    const done = button.dataset.done;
    if (text) text.textContent = done || 'Copied';
    else button.setAttribute('aria-label', done || 'Copied');
    announce(done || (button.dataset.copy || 'Value') + ' copied');
    setTimeout(() => {
      delete button.dataset.copied;
      button.querySelector('svg')?.replaceWith(icon(button.dataset.icon || 'action.copy', size));
      if (text) text.textContent = before;
      else button.setAttribute('aria-label', label);
    }, 1500);
  }

  function flash(el, text) {
    if (!el || el.dataset.flash) return;
    const before = el.textContent;
    el.dataset.flash = '1';
    el.classList.add('row__sub--flash');
    el.textContent = text;
    announce(text);
    setTimeout(() => {
      delete el.dataset.flash;
      el.classList.remove('row__sub--flash');
      el.textContent = before;
    }, 1500);
  }

  function now() {
    return frozen ? 1796212812 : Date.now() / 1000;
  }

  function totpCode(key, step) {
    let x = (Math.imul(key + 1, 2654435761) ^ Math.imul(step, 40503)) >>> 0;
    x = Math.imul(x ^ (x >>> 15), 2246822519) >>> 0;
    x = (x ^ (x >>> 13)) >>> 0;
    return String(x % 1000000).padStart(6, '0').replace(/(\d{3})(\d{3})/, '$1 $2');
  }

  function totp(el) {
    const circumference = 2 * Math.PI * 8;
    const arc = svg('circle', { class: 'totp__arc', cx: 10, cy: 10, r: 8, 'stroke-dasharray': circumference });
    const ring = svg('svg', { viewBox: '0 0 20 20', width: 20, height: 20, 'aria-hidden': 'true' });
    ring.append(svg('circle', { class: 'totp__track', cx: 10, cy: 10, r: 8 }), arc);
    const code = h('span', { class: 'totp__code' });
    const seconds = h('span', { role: 'timer', 'aria-label': 'Seconds until the code changes' });
    el.dataset.ready = '1';
    el.classList.add('totp');
    el.replaceChildren(code, h('span', { class: 'totp__timer' }, ring, seconds));
    el.tick = () => {
      const time = now();
      const left = 30 - Math.floor(time % 30);
      code.textContent = totpCode(Number(el.dataset.totp), Math.floor(time / 30));
      seconds.textContent = left;
      arc.setAttribute('stroke-dashoffset', circumference * (1 - left / 30));
      el.classList.toggle('is-ending', left <= 5);
    };
    el.tick();
    return el;
  }

  function strength(score) {
    const [word, kind] = STRENGTH[score - 1];
    return h('span', { class: 'strength status--' + kind, dataset: { ready: '1' } },
      h('span', { class: 'strength__bar', 'aria-hidden': 'true' }, [1, 2, 3, 4].map(n => h('i', { class: n <= score ? 'is-on' : null }))),
      h('span', { text: word }));
  }

  function status(kind, label, badge) {
    return h('span', { class: `status status--${kind}` + (badge ? ' status--badge' : '') }, icon('status.' + kind, 14), h('span', { text: label }));
  }

  function tile({ glyph, text, color, size = 28 }) {
    const iconSize = size >= 56 ? 24 : size >= 40 ? 20 : size >= 28 ? 16 : 12;
    return h('span', { class: 'tile' + (size === 28 ? '' : ' tile--' + size), 'data-color': color, 'aria-hidden': 'true' }, glyph ? icon(glyph, iconSize) : text);
  }

  function random() {
    if (!frozen) return crypto.getRandomValues(new Uint32Array(1))[0] / 4294967296;
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    return seed / 4294967296;
  }

  function pick(list) {
    return list[Math.floor(random() * list.length)];
  }

  function generate(opts) {
    if (opts.kind === 'passphrase') {
      const words = Array.from({ length: opts.words }, () => pick(WORDS)).map(word => opts.capitalise ? word[0].toUpperCase() + word.slice(1) : word);
      if (opts.number) words[Math.floor(random() * words.length)] += Math.floor(random() * 90 + 10);
      return { value: words.join('-'), bits: opts.words * 12.9 };
    }
    const pools = ['abcdefghijkmnopqrstuvwxyz', opts.upper && 'ABCDEFGHJKLMNPQRSTUVWXYZ', opts.digits && '23456789', opts.symbols && '!#$%&*+-=?@^_'].filter(Boolean);
    const all = pools.join('');
    const chars = pools.map(pick);
    while (chars.length < opts.length) chars.push(pick(all));
    for (let i = chars.length - 1; i > 0; i--) {
      const j = Math.floor(random() * (i + 1));
      [chars[i], chars[j]] = [chars[j], chars[i]];
    }
    return { value: chars.slice(0, opts.length).join(''), bits: opts.length * Math.log2(all.length) };
  }

  function generator({ onUse, useLabel = 'Use password' } = {}) {
    const opts = { kind: 'password', length: 20, upper: true, digits: true, symbols: true, words: 5, capitalise: false, number: true };
    const name = 'gen-' + (++uid);
    const output = h('output', { class: 'secret generator__value', 'aria-label': 'Generated password' });
    const meter = h('span');
    const controls = h('div', { class: 'stack stack--8' });
    let current = '';

    function roll() {
      const result = generate(opts);
      current = result.value;
      output.replaceChildren(...secretRuns(current));
      meter.replaceChildren(strength(result.bits < 45 ? 1 : result.bits < 60 ? 2 : result.bits < 80 ? 3 : 4));
    }

    function range(label, key, min, max) {
      const id = name + key;
      const value = h('span', { class: 'tnum', text: opts[key] });
      return h('div', { class: 'stack stack--4' },
        h('div', { class: 'cluster cluster--between t-body-sm' }, h('label', { for: id, text: label }), value),
        h('input', { id, class: 'slider', type: 'range', min, max, value: opts[key], oninput: e => { opts[key] = Number(e.target.value); value.textContent = opts[key]; roll(); } }));
    }

    function toggle(label, key) {
      const id = name + key;
      return h('div', { class: 'option option--between t-body-sm' }, h('label', { for: id, text: label }),
        h('input', { id, class: 'switch', type: 'checkbox', role: 'switch', checked: opts[key], onchange: e => { opts[key] = e.target.checked; roll(); } }));
    }

    function renderControls() {
      controls.replaceChildren(...(opts.kind === 'password'
        ? [range('Length', 'length', 8, 64), toggle('Uppercase letters', 'upper'), toggle('Digits', 'digits'), toggle('Symbols', 'symbols')]
        : [range('Words', 'words', 3, 10), toggle('Capitalise words', 'capitalise'), toggle('Include a number', 'number')]));
    }

    const kinds = h('div', { class: 'segmented', role: 'radiogroup', 'aria-label': 'Generator type' },
      [['password', 'Random characters'], ['passphrase', 'Passphrase']].map(([id, label]) => h('label', null,
        h('input', { type: 'radio', name, value: id, checked: opts.kind === id, onchange: () => { opts.kind = id; renderControls(); roll(); } }), label)));

    renderControls();
    roll();
    return h('div', { class: 'generator stack' },
      h('div', { class: 'well generator__well' }, output,
        h('div', { class: 'cluster cluster--between' }, meter,
          h('div', { class: 'cluster cluster--4' },
            h('button', { type: 'button', class: 'icon-btn icon-btn--sm', 'aria-label': 'Generate another', 'data-tip': 'top', onclick: roll }, icon('action.regenerate', 14)),
            h('button', { type: 'button', class: 'icon-btn icon-btn--sm', 'aria-label': 'Copy password', 'data-tip': 'top-end', 'data-copy': 'Generated password' }, icon('action.copy', 14))))),
      kinds, controls,
      onUse && h('button', { type: 'button', class: 'btn btn--primary btn--block', onclick: () => onUse(current) }, useLabel));
  }

  function splitter(el, { min, max, get, set, step = 16, collapse, reset }) {
    const sync = () => el.setAttribute('aria-valuenow', Math.round(get()));
    Object.entries({ role: 'separator', tabindex: 0, 'aria-orientation': 'vertical', 'aria-valuemin': min, 'aria-valuemax': max }).forEach(([k, v]) => el.setAttribute(k, v));
    const apply = value => { set(Math.max(min, Math.min(max, value))); sync(); };
    el.addEventListener('pointerdown', event => {
      const startX = event.clientX, start = get();
      el.setPointerCapture(event.pointerId);
      el.dataset.dragging = '1';
      const move = e => {
        const next = start + e.clientX - startX;
        if (collapse && next < min - 64) collapse(true);
        else { collapse?.(false); apply(next); }
      };
      const up = () => { delete el.dataset.dragging; el.removeEventListener('pointermove', move); el.removeEventListener('pointerup', up); };
      el.addEventListener('pointermove', move);
      el.addEventListener('pointerup', up);
    });
    el.addEventListener('dblclick', () => apply(reset));
    el.addEventListener('keydown', event => {
      const next = { ArrowLeft: get() - step, ArrowRight: get() + step, Home: min, End: max }[event.key];
      if (next !== undefined) { event.preventDefault(); collapse?.(false); apply(next); }
      else if (event.key === 'Enter' && collapse) { event.preventDefault(); collapse(); }
    });
    sync();
    return sync;
  }

  function roving(container, selector) {
    const items = () => [...container.querySelectorAll(selector)].filter(el => el.offsetParent !== null);
    const sync = active => items().forEach((el, i) => { el.tabIndex = (active ? el === active : i === 0) ? 0 : -1; });
    container.addEventListener('keydown', event => {
      const list = items();
      const index = list.indexOf(document.activeElement);
      if (index < 0) return;
      const next = { ArrowDown: index + 1, ArrowUp: index - 1, Home: 0, End: list.length - 1 }[event.key];
      if (next === undefined || next < 0 || next >= list.length) return;
      event.preventDefault();
      sync(list[next]);
      list[next].focus();
    });
    container.addEventListener('focusin', event => { if (event.target.matches(selector)) sync(event.target); });
    sync(container.querySelector(selector + '[aria-current="true"]'));
    return sync;
  }

  function fakeQr(size = 29) {
    const el = svg('svg', { class: 'qr', viewBox: `0 0 ${size} ${size}`, role: 'img', 'aria-label': 'Sample QR code' });
    const finder = (x, y) => {
      el.append(svg('rect', { x, y, width: 7, height: 7, fill: 'currentColor' }), svg('rect', { x: x + 1, y: y + 1, width: 5, height: 5, class: 'qr__gap' }), svg('rect', { x: x + 2, y: y + 2, width: 3, height: 3, fill: 'currentColor' }));
    };
    let x = 7919;
    for (let row = 0; row < size; row++) {
      for (let col = 0; col < size; col++) {
        x = (Math.imul(x, 1103515245) + 12345) >>> 0;
        const inFinder = (row < 8 && col < 8) || (row < 8 && col >= size - 8) || (row >= size - 8 && col < 8);
        if (!inFinder && (x >>> 16) % 2) el.append(svg('rect', { x: col, y: row, width: 1, height: 1, fill: 'currentColor' }));
      }
    }
    finder(0, 0); finder(size - 7, 0); finder(0, size - 7);
    return el;
  }

  document.addEventListener('click', event => {
    const reveal = event.target.closest('[data-reveal]');
    if (reveal) toggleReveal(reveal);
    const copy = event.target.closest('[data-copy]');
    if (copy) confirmCopy(copy);
  });

  addEventListener('message', event => {
    if (event.data?.obsidianProtoReady) broadcast(event.source);
    else if (event.data?.obsidianProtoHeight) {
      const frame = [...document.querySelectorAll('iframe[data-autoheight]')].find(el => el.contentWindow === event.source);
      if (frame) frame.style.height = event.data.obsidianProtoHeight + 'px';
    }
    else if (event.data?.obsidianProtoState) setState(event.data.obsidianProtoState);
    else if (event.data?.obsidianProto) {
      const { theme, accent = '' } = event.data.obsidianProto;
      setAppearance({ mode: polarityOf(theme), [polarityOf(theme)]: theme, accent }, false);
    }
  });

  setInterval(() => document.querySelectorAll('[data-totp][data-ready]').forEach(el => el.tick()), 1000);

  try { setAppearance(JSON.parse(saved(APPEARANCE_KEY) || '{}'), false); } catch {}
  const asked = params.get('theme');
  if (asked) setTheme(asked, false);
  setAppearance({ ...Object.fromEntries(['mode', 'light', 'dark'].filter(key => params.get(key)).map(key => [key, params.get(key)])), ...(params.has('accent') ? { accent: '#' + params.get('accent') } : {}) }, false);
  lightScheme.addEventListener('change', applyAppearance);
  moreContrast.addEventListener('change', applyAppearance);
  setInterval(() => { if (resolvedTheme() !== currentTheme()) applyAppearance(); }, 30000);
  if (params.get('density')) root.dataset.density = params.get('density');
  root.dataset.iconSet = window.OBSIDIAN_ICON_SET.id;
  if (bare) root.dataset.bare = '';

  document.addEventListener('DOMContentLoaded', () => {
    protoBar();
    hydrate();
    applyState();
    for (const frame of document.querySelectorAll('iframe')) frame.addEventListener('load', () => broadcast(frame.contentWindow));
    if (parent !== window) {
      parent.postMessage({ obsidianProtoReady: true }, '*');
      if (document.body.hasAttribute('data-autoheight')) new ResizeObserver(() => parent.postMessage({ obsidianProtoHeight: document.body.offsetHeight }, '*')).observe(document.body);
    }
  });

  window.Kit = {
    h, icon, mark, hydrate, menu, popover, dialog, announce, flash, status, strength, tile, totp, generate, generator, splitter, roving, fakeQr,
    setSecret, setTheme, currentTheme, setAppearance, themePicker, appearance, setDensity, setState, onState, params, bare, frozen, platform,
    get state() { return state; }
  };
})();
