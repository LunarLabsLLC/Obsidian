(() => {
  const { h, icon, mark, status } = Kit;

  function keyGroups(key, secret) {
    const parts = key.split('-');
    if (!secret) return parts.map(group => h('span', { text: group }));
    const spans = parts.map((group, index) => h('span', { text: index < parts.length - 1 ? group + '-' : group }));
    spans.splice(5, 0, h('span'));
    return spans;
  }

  function sheet({ account, server, secretKey, recoveryKey, made }) {
    const line = (term, detail) => h('div', null, h('dt', { text: term }), detail);
    const qr = h('div', { class: 'kit-sheet__qr', hidden: true }, h('span', null, Kit.fakeQr()),
      h('span', { text: 'Scan this code with the Obsidian app on a new device instead of typing the Secret Key.' }));
    const el = h('figure', { class: 'kit-sheet', 'aria-label': 'Recovery kit preview' },
      h('div', { class: 'kit-sheet__head' }, mark(20), 'Obsidian recovery kit'),
      h('dl', null,
        made && line('Made', h('dd', { text: made })),
        line('Account', h('dd', { class: 'ident', text: account })),
        server && line('Server', h('dd', { class: 'ident', text: server })),
        line('Secret Key', h('dd', { class: 'key key--secret' }, keyGroups(secretKey, true))),
        line('Recovery Key', h('dd', { class: 'key' }, keyGroups(recoveryKey)))),
      qr);
    return { el, qr };
  }

  function kitStep(root, { title, lead, context, keys, warning, kit, fileName = 'obsidian-recovery-kit.txt', back, later, note, onSaved, onNext, onBack, onLater }) {
    const heading = h('h1', { class: 't-display', tabindex: -1, 'aria-describedby': context?.id, text: title });
    const save = h('button', { type: 'button', class: 'btn btn--primary', onclick: () => onSaved('Saved as ' + fileName) }, icon('action.download'), 'Save kit');
    const print = h('button', { type: 'button', class: 'btn', onclick: () => onSaved('Sent to the printer') }, icon('action.print'), 'Print');
    const result = h('p', { role: 'status' });
    const missing = h('p', { class: 'field__error', hidden: true, role: 'alert' }, icon('status.danger', 14), h('span', { text: 'Save or print the kit before you continue.' }));
    const next = h('button', { type: 'button', class: 'btn', text: 'I saved it, continue' });
    const paper = sheet(kit);
    let saved = false;

    next.addEventListener('click', () => {
      if (saved) return onNext();
      missing.hidden = false;
      save.focus();
    });

    root.replaceChildren(
      h('div', { class: 'stack stack--24' },
        context,
        h('div', { class: 'flow__head' }, heading, h('p', { text: lead })),
        h('ul', { class: 'def-list' }, keys.map(([glyph, name, text]) => h('li', null, icon(glyph), h('div', null, h('strong', { text: name }), h('span', { text }))))),
        h('div', { class: 'banner status--warning' }, icon('status.warning'), h('span', { text: warning })),
        h('div', { class: 'stack stack--8' }, h('div', { class: 'cluster' }, save, print), result, missing),
        h('div', { class: later ? 'cluster cluster--wrap' : 'cluster' },
          back && h('button', { type: 'button', class: 'btn', onclick: () => onBack(), text: back }),
          next,
          later && h('button', { type: 'button', class: 'btn btn--ghost', onclick: () => onLater(), text: later })),
        note && h('p', { class: 'flow__note', text: note })),
      paper.el);

    return {
      heading, qr: paper.qr, save,
      setSaved(text) {
        saved = Boolean(text);
        save.classList.toggle('btn--primary', !saved);
        next.classList.toggle('btn--primary', saved);
        result.replaceChildren(...(saved ? [status('success', text)] : []));
        if (saved) missing.hidden = true;
      },
      setMissing(on) { missing.hidden = !on; }
    };
  }

  function checkStep(root, { title, lead, mismatch, expected, notice, actions = [], onConfirmed }) {
    const heading = h('h1', { class: 't-display', tabindex: -1, text: title });
    const input = h('input', { class: 'input key-input', id: 'tail', type: 'text', maxlength: 4, autocomplete: 'off', spellcheck: 'false', autocapitalize: 'characters', 'aria-describedby': 'tail-error', style: 'max-width:120px' });
    const error = h('p', { class: 'field__error', id: 'tail-error', hidden: true, role: 'alert' }, icon('status.danger', 14), h('span', { text: mismatch }));
    const submit = h('button', { type: 'submit', class: 'btn btn--primary', text: 'Confirm' });

    function setWrong(on) {
      error.hidden = !on;
      if (on) input.setAttribute('aria-invalid', 'true');
      else input.removeAttribute('aria-invalid');
    }

    root.replaceChildren(
      h('div', { class: 'flow__head' }, heading, h('p', { text: lead })),
      h('div', { class: 'field' }, h('label', { class: 'field__label', for: 'tail', text: 'Last four characters of the Recovery Key' }), input, error),
      notice,
      h('div', { class: 'cluster' }, actions, submit));

    root.onsubmit = event => {
      event.preventDefault();
      const ok = input.value.trim().toUpperCase().replace(/O/g, '0') === expected();
      setWrong(!ok);
      if (ok) onConfirmed();
      else input.select();
    };

    return { heading, input, submit, setWrong };
  }

  const SIGNUP = {
    kit: {
      title: 'Save your recovery kit',
      lead: 'The kit holds two keys made on this device. The server never receives either of them.',
      keys: [
        ['item.passkey', 'Secret Key', 'Needed once, together with your master password, when you sign in on a new device.'],
        ['item.recovery-codes', 'Recovery Key', 'Recovers your account by itself if you forget your master password. Keep it where only you can reach it.']
      ],
      warning: 'If you forget your password and have neither this kit nor a signed-in device, nobody can restore your account: not Scala Studios, and not the person who runs your server. Obsidian staff will never ask for your Recovery Key.'
    },
    check: {
      title: 'Check your kit',
      lead: 'Open the kit you saved and enter the last four characters of the Recovery Key. This confirms the copy is readable.',
      mismatch: 'That does not match your Recovery Key. Check the last group in your kit.'
    }
  };

  window.Recovery = { kitStep, checkStep, SIGNUP };
})();
