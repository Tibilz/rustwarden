'use strict';

// ---------- Generator ----------

// Regeln eines vorhandenen Passworts: Länge, Zeichenarten und genau die verwendeten Sonderzeichen.
// Der Inhalt des alten Passworts fließt nicht ein – das neue ist vollständig zufällig.
function rulesOf(pw) {
  const chars = [...pw];
  const special = [...new Set(chars.filter((c) => /[!-\/:-@\[-`{-~]/.test(c)))].join('');
  return {
    type: 'password',
    length: Math.min(128, Math.max(5, chars.length)),
    upper: /[A-Z]/.test(pw),
    lower: /[a-z]/.test(pw),
    numbers: /[0-9]/.test(pw),
    special: !!special,
    specialChars: special,
    avoidAmbiguous: false,
  };
}

function describeRules(r) {
  return [
    `${r.length} Zeichen`,
    r.upper && 'A–Z',
    r.lower && 'a–z',
    r.numbers && '0–9',
    r.special && 'Sonderzeichen ' + r.specialChars,
  ]
    .filter(Boolean)
    .join(' · ');
}

function viewGenerator(onUse, oldPassword) {
  const prev = [...app.childNodes];
  const prevTimer = timer;
  timer = null;
  const back = () => {
    app.replaceChildren(...prev);
    timer = prevTimer;
  };
  let o = { type: 'password', length: 20, upper: true, lower: true, numbers: true, special: true, avoidAmbiguous: false, words: 4, separator: '-', capitalize: false, includeNumber: false };
  try {
    o = { ...o, ...JSON.parse(localStorage.getItem('gen') || '{}') };
  } catch {}
  const out = el('div', { class: 'out mono' }, '…');
  const opts = el('div');
  // „Vom alten Passwort ableiten“: nur im Eintrag mit vorhandenem Passwort; wird nicht gespeichert.
  const derived = oldPassword ? rulesOf(String(oldPassword)) : null;
  let derive = false;
  const gen = async () => {
    if (!derive) {
      try {
        localStorage.setItem('gen', JSON.stringify(o));
      } catch {}
    }
    try {
      out.textContent = (await send('generate', { opts: derive ? derived : o })).value;
    } catch (e) {
      toast(e.message);
    }
  };
  const check = (key, label) => {
    const c = el('input', { type: 'checkbox', onchange: () => ((o[key] = c.checked), gen()) });
    c.checked = !!o[key];
    return el('label', { class: 'check' }, c, label);
  };
  const range = (key, label, min, max) => {
    const val = el('span', {}, String(o[key]));
    const r = el('input', {
      type: 'range',
      min,
      max,
      value: o[key],
      oninput: () => ((o[key] = Number(r.value)), (val.textContent = r.value), gen()),
    });
    return [el('label', {}, label, ': ', val), r];
  };
  const drawOpts = () => {
    type.disabled = derive;
    if (derive) {
      opts.replaceChildren(el('p', { class: 'muted small' }, 'Wie das alte Passwort: ', describeRules(derived)));
    } else if (o.type === 'username') {
      const mode = el(
        'select',
        { value: o.mode || 'word', onchange: () => ((o.mode = mode.value), drawOpts(), gen()) },
        el('option', { value: 'word' }, 'Zufälliges Wort'),
        el('option', { value: 'subaddress' }, 'Plus-Adresse (name+xyz@…)'),
        el('option', { value: 'catchall' }, 'Catch-all-Domain (xyz@domain)'),
      );
      const mail = el('input', {
        type: 'text',
        placeholder: o.mode === 'catchall' ? 'example.com' : 'name@example.com',
        value: o.email || '',
        onchange: () => ((o.email = mail.value), gen()),
      });
      const rest = o.mode && o.mode !== 'word' ? [el('label', {}, 'Adresse'), mail] : [check('capitalize', 'Großschreiben'), check('includeNumber', 'Zahl einfügen')];
      opts.replaceChildren(el('label', {}, 'Variante'), mode, ...rest);
    } else if (o.type === 'passphrase') {
      const sep = el('input', { type: 'text', maxlength: 3, value: o.separator, oninput: () => ((o.separator = sep.value), gen()) });
      opts.replaceChildren(
        ...[range('words', 'Wörter', 3, 12), el('label', {}, 'Trennzeichen'), sep, check('capitalize', 'Großschreiben'), check('includeNumber', 'Zahl einfügen')].flat(),
      );
    } else {
      opts.replaceChildren(
        ...[
          range('length', 'Länge', 8, 64),
          check('upper', 'Großbuchstaben (A–Z)'),
          check('lower', 'Kleinbuchstaben (a–z)'),
          check('numbers', 'Ziffern (0–9)'),
          check('special', 'Sonderzeichen (!@#$%^&*)'),
          check('avoidAmbiguous', 'Mehrdeutige Zeichen vermeiden'),
        ].flat(),
      );
    }
  };
  const type = el(
    'select',
    { value: o.type, onchange: () => ((o.type = type.value), drawOpts(), gen()) },
    el('option', { value: 'password' }, 'Passwort'),
    el('option', { value: 'passphrase' }, 'Passphrase'),
    el('option', { value: 'username' }, 'Benutzername'),
  );
  app.replaceChildren(
    header('Generator', { back }),
    el(
      'main',
      {},
      out,
      el(
        'div',
        { class: 'btns' },
        el('button', { onclick: gen }, 'Neu erzeugen'),
        el('button', { onclick: () => copy(out.textContent, o.type === 'username' ? 'Benutzername' : 'Passwort') }, 'Kopieren'),
        onUse && el('button', { class: 'primary', onclick: () => (onUse(out.textContent), back()) }, 'Übernehmen'),
      ),
      derived &&
        el(
          'label',
          { class: 'check' },
          el('input', {
            type: 'checkbox',
            onchange: (e) => ((derive = e.target.checked), drawOpts(), gen()),
          }),
          'Vom alten Passwort ableiten',
        ),
      derived && el('p', { class: 'muted small hint' }, 'Gleiche Länge und Zeichenarten wie das bisherige Passwort, Inhalt neu und zufällig – für Seiten mit strengen Passwortregeln.'),
      el('label', {}, 'Art'),
      type,
      opts,
    ),
  );
  drawOpts();
  gen();
}
