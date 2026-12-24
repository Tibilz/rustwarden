'use strict';

// ---------- Detail ----------

function fieldRow(label, value, { secret, mono, copyLabel, link } = {}) {
  if (value == null || value === '') return null;
  let shown = !secret;
  const v = el('div', { class: 'v' + (mono || secret ? ' mono' : '') });
  const draw = () => (v.textContent = shown ? value : '••••••••••');
  draw();
  return el(
    'div',
    { class: 'field' },
    el('div', { class: 'body' }, el('div', { class: 'k' }, label), v),
    secret && el('button', { class: 'icon', title: 'Anzeigen/Verbergen', onclick: () => ((shown = !shown), draw()) }, icon('eye')),
    link && el('button', { class: 'icon', title: 'Öffnen', onclick: () => browser.tabs.create({ url: link }) }, icon('external')),
    el('button', { class: 'icon', title: 'Kopieren', onclick: () => copy(value, copyLabel || label) }, icon('copy')),
  );
}

async function viewItem(id) {
  let it;
  try {
    const s = data && data.items.find((x) => x.id === id);
    if (s && !(await guard(s))) return;
    it = (await send('get', { id })).item;
  } catch (e) {
    return toast(e.message);
  }
  const rows = [];
  const canEdit = it.edit !== false && !it.decryptError;
  const addAttachment = busy(null, async () => {
    if (!inTab) return openTab('item/' + id);
    const file = await pickFile();
    if (!file) return;
    toast('Wird verschlüsselt und hochgeladen …');
    await send('attAdd', { id, name: file.name, b64: await fileB64(file) });
    toast('Anhang gespeichert');
    await loadList();
    await viewItem(id);
  });
  const table = (obj, defs) => defs.forEach(([k, label, secret]) => rows.push(fieldRow(label, obj && obj[k], { secret })));

  if (it.type === 1) {
    const l = it.login || {};
    rows.push(fieldRow('Benutzername', l.username));
    rows.push(fieldRow('Passwort', l.password, { secret: true }));
    if (l.totp) {
      const code = el('div', { class: 'v mono' }, '…');
      const left = el('span', { class: 'muted small' });
      let cur = null;
      const tick = async () => {
        if (!cur || Date.now() / 1000 >= cur.until) {
          try {
            const t = (await send('totp', { id })).totp;
            cur = { code: t.code, until: Math.floor(Date.now() / 1000) + t.remaining };
          } catch (e) {
            code.textContent = e.message;
            return;
          }
        }
        code.textContent = cur.code.replace(/^(\d{3})(\d{3})$/, '$1 $2');
        left.textContent = `${Math.max(0, Math.ceil(cur.until - Date.now() / 1000))} s`;
      };
      rows.push(
        el(
          'div',
          { class: 'field' },
          el('div', { class: 'body' }, el('div', { class: 'k' }, 'Einmalcode (TOTP)'), code),
          left,
          el('button', { class: 'icon', title: 'Kopieren', onclick: () => cur && copy(cur.code, 'Code') }, icon('copy')),
        ),
      );
      tick();
      setTimeout(() => (timer = setInterval(tick, 1000)));
    }
    (l.uris || []).forEach((u) => {
      const href = /^https?:\/\//i.test(u.uri || '') ? u.uri : null;
      rows.push(fieldRow('Website', u.uri, { link: href }));
    });
    (l.fido2Credentials || []).forEach((c) =>
      rows.push(
        fieldRow('Passkey', [c.rpId, c.userName, c.creationDate && `erstellt ${new Date(c.creationDate).toLocaleDateString('de-DE')}`].filter(Boolean).join(' · ')),
      ),
    );
  } else if (it.type === 3) table(it.card, CARD);
  else if (it.type === 4) table(it.identity, IDENT);
  else if (it.type === 5) table(it.sshKey, SSH);

  rows.push(fieldRow('Notizen', it.notes));
  (it.fields || []).forEach((f) => {
    if (f.type === 3) return;
    const val = f.type === 2 ? (f.value === 'true' ? 'Ja' : 'Nein') : f.value;
    rows.push(fieldRow(f.name || 'Feld', val, { secret: f.type === 1 }));
  });
  (it.attachments || []).forEach((a) =>
    rows.push(
      el(
        'div',
        { class: 'field' },
        el('div', { class: 'body' }, el('div', { class: 'k' }, 'Anhang'), el('div', { class: 'v' }, `${a.fileName || '?'} (${a.sizeName || ''})`)),
        el(
          'button',
          {
            class: 'icon',
            title: 'Herunterladen',
            onclick: busy(null, async () => {
              if (!inTab) return openTab('item/' + id);
              const r = await send('attGet', { id, attId: a.id });
              download(r.name, b64Bytes(r.b64));
            }),
          },
          icon('download'),
        ),
        canEdit &&
          el(
            'button',
            {
              class: 'icon',
              title: 'Anhang löschen',
              onclick: busy(null, async () => {
                if (!confirm('Anhang löschen?')) return;
                await send('attDel', { id, attId: a.id });
                await loadList();
                await viewItem(id);
              }),
            },
            icon('x'),
          ),
      ),
    ),
  );
  if ((it.passwordHistory || []).length) {
    rows.push(el('label', {}, 'Passwortverlauf'));
    it.passwordHistory.forEach((h) =>
      rows.push(fieldRow(new Date(h.lastUsedDate).toLocaleString('de-DE'), h.password, { secret: true, copyLabel: 'Altes Passwort' })),
    );
  }
  const folder = data && data.folders.find((f) => f.id === it.folderId);
  const meta = [
    TYPE[it.type],
    folder && `Ordner: ${folder.name}`,
    it.organizationId && 'Organisation',
    it.revisionDate && `Geändert: ${new Date(it.revisionDate).toLocaleString('de-DE')}`,
  ].filter(Boolean);

  const canFill = !inTab && !it.deletedDate && [1, 3, 4].includes(it.type);
  const editable = canEdit;
  render(
    header(it.name || '(ohne Namen)', { back: () => viewMain(false) }),
    el(
      'main',
      {},
      it.decryptError && el('p', { class: 'error' }, 'Dieser Eintrag konnte nicht vollständig entschlüsselt werden.'),
      rows,
      el('p', { class: 'muted small' }, meta.join(' · ')),
      el(
        'div',
        { class: 'btns' },
        canFill && el('button', { class: 'primary', onclick: () => doFill({ id, reprompt: false }) }, 'Ausfüllen'),
        !it.deletedDate && editable && el('button', { onclick: () => viewEdit(it) }, 'Bearbeiten'),
        !it.deletedDate && editable && el('button', { onclick: addAttachment }, 'Anhang +'),
        it.deletedDate &&
          el('button', { onclick: busy(null, async () => (await send('restore', { id }), toast('Wiederhergestellt'), viewMain())) }, 'Wiederherstellen'),
        editable &&
          el(
            'button',
            {
              class: 'danger',
              onclick: busy(null, async () => {
                if (!confirm(it.deletedDate ? 'Endgültig löschen?' : 'In den Papierkorb verschieben?')) return;
                await send('remove', { id });
                toast('Gelöscht');
                await viewMain();
              }),
            },
            it.deletedDate ? 'Endgültig löschen' : 'Löschen',
          ),
      ),
    ),
  );
}

// ---------- Bearbeiten ----------

function viewNew() {
  const host = tab && /^https?:/.test(tab.url || '') ? new URL(tab.url) : null;
  const pick = (type) => {
    const v = { type, name: '', notes: null, favorite: false, reprompt: 0, folderId: null, fields: [] };
    if (type === 1) {
      v.name = host ? host.hostname.replace(/^www\./, '') : '';
      v.login = { username: null, password: null, totp: null, uris: host ? [{ uri: host.origin, match: null }] : [] };
    } else if (type === 2) v.secureNote = { type: 0 };
    else if (type === 3) v.card = {};
    else if (type === 4) v.identity = {};
    viewEdit(v);
  };
  render(
    header('Neuer Eintrag', { back: () => viewMain(false) }),
    el(
      'main',
      { class: 'flush' },
      [1, 3, 4, 2].map((t) =>
        el(
          'div',
          { class: 'row', onclick: () => pick(t) },
          el('div', { class: 'badge' }, BADGE[t]),
          el('div', { class: 'txt' }, el('div', { class: 'name' }, TYPE[t])),
        ),
      ),
    ),
  );
}

function viewEdit(orig) {
  const v = structuredClone(orig);
  const inputs = [];
  const bind = (obj, key, label, opts = {}) => {
    const tag = opts.area ? 'textarea' : 'input';
    const inp = el(tag, {
      type: opts.secret ? 'password' : 'text',
      class: opts.secret || opts.mono ? 'mono' : '',
      autocomplete: 'off',
      spellcheck: 'false',
      value: obj[key] ?? '',
    });
    inputs.push(() => (obj[key] = inp.value === '' ? null : inp.value));
    const extra = [];
    if (opts.secret) {
      extra.push(el('button', { type: 'button', class: 'icon', title: 'Anzeigen', onclick: () => (inp.type = inp.type === 'password' ? 'text' : 'password') }, icon('eye')));
    }
    if (opts.generate) {
      extra.push(
        el(
          'button',
          {
            type: 'button',
            class: 'icon',
            title: 'Generieren',
            onclick: () =>
              viewGenerator(
                (val) => {
                  inp.value = val;
                  inp.type = 'text';
                },
                key === 'password' ? obj[key] || inp.value : null,
              ),
          },
          icon('dice'),
        ),
      );
    }
    return [el('label', {}, label), extra.length ? el('div', { class: 'inline' }, inp, extra) : inp];
  };

  const body = [bind(v, 'name', 'Name')];
  if (v.type === 1) {
    v.login = v.login || {};
    body.push(bind(v.login, 'username', 'Benutzername'));
    body.push(bind(v.login, 'password', 'Passwort', { secret: true, generate: true }));
    body.push(bind(v.login, 'totp', 'TOTP-Schlüssel oder otpauth://-URI', { mono: true }));

    const uriBox = el('div');
    const uriRows = [];
    const addUri = (u) => {
      const inp = el('input', { type: 'text', placeholder: 'https://…', value: u.uri || '', autocomplete: 'off' });
      const sel = el(
        'select',
        { class: 'narrow', value: u.match == null ? '' : String(u.match) },
        Object.entries(MATCH).map(([k, n]) => el('option', { value: k }, n)),
      );
      const entry = { get: () => ({ uri: inp.value.trim(), match: sel.value === '' ? null : Number(sel.value) }) };
      const line = el(
        'div',
        { class: 'inline', style: 'margin-bottom:5px' },
        inp,
        sel,
        el('button', { type: 'button', class: 'icon', onclick: () => (line.remove(), uriRows.splice(uriRows.indexOf(entry), 1)) }, icon('x')),
      );
      uriRows.push(entry);
      uriBox.append(line);
    };
    (v.login.uris || []).forEach(addUri);
    inputs.push(() => (v.login.uris = uriRows.map((r) => r.get()).filter((u) => u.uri)));
    body.push(el('label', {}, 'Websites'), uriBox, el('button', { type: 'button', class: 'link', onclick: () => addUri({}) }, '+ Website hinzufügen'));
  } else if (v.type === 3) {
    v.card = v.card || {};
    CARD.forEach(([k, label, secret]) => body.push(bind(v.card, k, label, { secret })));
  } else if (v.type === 4) {
    v.identity = v.identity || {};
    IDENT.forEach(([k, label, secret]) => body.push(bind(v.identity, k, label, { secret })));
  }
  body.push(bind(v, 'notes', 'Notizen', { area: true }));

  // Benutzerdefinierte Felder (verknüpfte Felder bleiben unverändert erhalten)
  const linked = (v.fields || []).filter((f) => f.type === 3);
  const fieldBox = el('div');
  const fieldRows = [];
  const addField = (f) => {
    const name = el('input', { type: 'text', placeholder: 'Name', value: f.name || '', autocomplete: 'off' });
    const val = el('input', { type: 'text', placeholder: 'Wert', value: f.value || '', autocomplete: 'off' });
    const type = el(
      'select',
      { class: 'narrow', value: String(f.type || 0) },
      el('option', { value: '0' }, 'Text'),
      el('option', { value: '1' }, 'Versteckt'),
      el('option', { value: '2' }, 'Ja/Nein'),
    );
    const entry = {
      get: () => ({ type: Number(type.value), name: name.value || null, value: val.value || null, linkedId: null }),
    };
    const line = el(
      'div',
      { class: 'inline', style: 'margin-bottom:5px' },
      name,
      val,
      type,
      el('button', { type: 'button', class: 'icon', onclick: () => (line.remove(), fieldRows.splice(fieldRows.indexOf(entry), 1)) }, icon('x')),
    );
    fieldRows.push(entry);
    fieldBox.append(line);
  };
  (v.fields || []).filter((f) => f.type !== 3).forEach(addField);
  inputs.push(() => (v.fields = [...fieldRows.map((r) => r.get()).filter((f) => f.name || f.value), ...linked]));
  body.push(el('label', {}, 'Eigene Felder'), fieldBox, el('button', { type: 'button', class: 'link', onclick: () => addField({}) }, '+ Feld hinzufügen'));

  const folder = el(
    'select',
    { value: v.folderId || '' },
    el('option', { value: '' }, 'Kein Ordner'),
    ((data && data.folders) || []).map((f) => el('option', { value: f.id }, f.name || '?')),
  );
  const dropKey = el('input', { type: 'checkbox' });
  const hasKey = v.type === 1 && ((v.login || {}).fido2Credentials || []).length > 0;
  if (hasKey) inputs.push(() => (v.login.removeFido2 = dropKey.checked));
  const fav = el('input', { type: 'checkbox' });
  fav.checked = !!v.favorite;
  const rep = el('input', { type: 'checkbox' });
  rep.checked = v.reprompt === 1;
  inputs.push(() => {
    v.folderId = folder.value || null;
    v.favorite = fav.checked;
    v.reprompt = rep.checked ? 1 : 0;
  });
  body.push(
    el('label', {}, 'Ordner'),
    folder,
    el('label', { class: 'check' }, fav, 'Favorit'),
    el('label', { class: 'check' }, rep, 'Master-Passwort erneut abfragen'),
    hasKey && el('label', { class: 'check' }, dropKey, 'Gespeicherten Passkey entfernen'),
  );

  if (!orig.id && data && (data.orgs || []).length) {
    const colBox = el('div');
    let checks = [];
    const drawCols = () => {
      checks = (data.collections || [])
        .filter((c) => c.organizationId === owner.value)
        .map((c) => {
          const cb = el('input', { type: 'checkbox' });
          return { id: c.id, cb, node: el('label', { class: 'check' }, cb, c.name || '?') };
        });
      colBox.replaceChildren(...checks.map((c) => c.node));
    };
    const owner = el(
      'select',
      { onchange: drawCols },
      el('option', { value: '' }, 'Ich (persönlich)'),
      data.orgs.map((o) => el('option', { value: o.id }, o.name || '?')),
    );
    inputs.push(() => {
      v.organizationId = owner.value || null;
      v.collectionIds = owner.value ? checks.filter((c) => c.cb.checked).map((c) => c.id) : null;
    });
    body.push(el('label', {}, 'Besitzer'), owner, colBox);
  }

  const btn = el('button', { class: 'primary' }, 'Speichern');
  const back = () => (orig.id ? viewItem(orig.id) : viewMain(false));
  render(
    header(orig.id ? 'Bearbeiten' : `${TYPE[v.type]} anlegen`, { back }),
    el(
      'main',
      {},
      el(
        'form',
        {
          onsubmit: busy(btn, async () => {
            inputs.forEach((f) => f());
            const r = await send('save', { view: v });
            toast('Gespeichert');
            await loadList();
            await viewItem(r.id);
          }),
        },
        body,
        el('div', { class: 'btns' }, el('button', { type: 'button', onclick: back }, 'Abbrechen'), btn),
      ),
    ),
  );
}
