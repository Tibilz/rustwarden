'use strict';

// ---------- Tresorliste ----------

async function loadList() {
  data = await send('list', { url: tab && tab.url });
  showOthers = false;
}

async function viewMain(reload = true) {
  if (reload || !data) await loadList();
  const search = el('input', {
    type: 'search',
    placeholder: 'Tresor durchsuchen',
    value: query,
    oninput: () => {
      query = search.value;
      drawList(list);
    },
  });
  const chip = (id, label) =>
    el(
      'button',
      {
        class: 'chip' + (filter === id ? ' on' : ''),
        onclick: () => {
          filter = id;
          viewMain(false);
        },
      },
      label,
    );
  const folderSel = el(
    'select',
    {
      value: folderFilter,
      onchange: () => {
        folderFilter = folderSel.value;
        drawList(list);
      },
    },
    el('option', { value: '' }, 'Alle Ordner'),
    el('option', { value: 'none' }, 'Kein Ordner'),
    data.folders.map((f) => el('option', { value: f.id }, f.name || '?')),
  );
  const list = el('main', { class: 'flush' });
  const p = data.pending;
  render(
    el(
      'header',
      {},
      search,
      iconBtn(
        'sync',
        'Mit Server abgleichen',
        busy(null, async () => {
          toast('Synchronisiere …');
          await send('sync');
          await viewMain();
          toast('Tresor ist aktuell');
        }),
      ),
      iconBtn('plus', 'Neuer Eintrag', () => viewNew()),
      iconBtn('dice', 'Generator', () => viewGenerator()),
      iconBtn('send', 'Send', () => viewSends()),
      iconBtn('gear', 'Einstellungen', () => viewSettings()),
    ),
    p &&
      el(
        'div',
        { class: 'banner' },
        el(
          'div',
          { class: 'txt' },
          p.kind === 'update' ? `Passwort für „${p.name}“ aktualisieren?` : `Login für ${p.host} speichern?`,
          p.username && el('div', { class: 'muted small' }, p.username),
        ),
        el('button', { class: 'primary', onclick: busy(null, async () => (await send('pendingAccept', { ts: p.ts }), toast('Gespeichert'), viewMain())) }, 'Speichern'),
        el('button', { title: 'Für diese Seite nie anbieten', onclick: busy(null, async () => (await send('neverDomain'), toast(`${p.host} ausgeschlossen`), viewMain())) }, 'Nie'),
        el('button', { title: 'Jetzt nicht', onclick: busy(null, async () => (await send('pendingDismiss'), viewMain())) }, '✕'),
      ),
    el(
      'div',
      { class: 'chips' },
      chip('all', 'Alle'),
      chip('fav', 'Favoriten'),
      chip('1', 'Logins'),
      chip('3', 'Karten'),
      chip('4', 'Identitäten'),
      chip('2', 'Notizen'),
      chip('trash', 'Papierkorb'),
      folderSel,
    ),
    list,
  );
  drawList(list);
  search.focus();
}

function drawList(root) {
  const q = query.trim().toLowerCase();
  const pass = (it) => {
    if (filter === 'trash') {
      if (!it.deleted) return false;
    } else {
      if (it.deleted) return false;
      if (filter === 'fav' && !it.fav) return false;
      if (/^\d$/.test(filter) && it.type !== Number(filter)) return false;
    }
    if (folderFilter === 'none' && it.folderId) return false;
    if (folderFilter && folderFilter !== 'none' && it.folderId !== folderFilter) return false;
    return !q || it.name.toLowerCase().includes(q) || (it.sub || '').toLowerCase().includes(q);
  };
  const items = data.items.filter(pass);
  const nodes = [];
  const plain = filter === 'all' && !q && !folderFilter;
  if (plain && tab && /^https?:/.test(tab.url || '')) {
    const byId = new Map(data.items.map((i) => [i.id, i]));
    const m = data.matchIds.map((id) => byId.get(id)).filter(Boolean);
    const others = (data.otherMatchIds || []).map((id) => byId.get(id)).filter(Boolean);
    nodes.push(el('div', { class: 'section' }, `Diese Seite (${m.length})`));
    if (m.length) m.forEach((it) => nodes.push(row(it, true)));
    else nodes.push(el('div', { class: 'empty' }, 'Keine passenden Logins für diese Seite.'));
    if (others.length) {
      if (showOthers) others.forEach((it) => nodes.push(row(it, true)));
      nodes.push(
        el(
          'div',
          { class: 'more' },
          el(
            'button',
            { class: 'link', onclick: () => ((showOthers = !showOthers), drawList(root)) },
            showOthers ? 'Weitere ausblenden' : `${others.length} weitere ${others.length === 1 ? 'passt' : 'passen'} ebenfalls`,
          ),
          el(
            'button',
            {
              class: 'link muted',
              title: 'Für diese Adresse wieder alle passenden Logins vorschlagen',
              onclick: busy(null, async () => {
                await send('forgetHost', { url: tab.url });
                toast('Zuordnung vergessen');
                await viewMain();
              }),
            },
            'Zuordnung vergessen',
          ),
        ),
      );
    }
    const st = data.settings || {};
    for (const [on, type, label] of [[st.showCards, 3, 'Karten'], [st.showIdentities, 4, 'Identitäten']]) {
      const list = on ? data.items.filter((i) => i.type === type && !i.deleted) : [];
      if (!list.length) continue;
      nodes.push(el('div', { class: 'section' }, `${label} (${list.length})`));
      list.forEach((it) => nodes.push(row(it, true)));
    }
    nodes.push(el('div', { class: 'section' }, `Alle Einträge (${items.length})`));
  }
  const MAX = 300;
  items.slice(0, MAX).forEach((it) => nodes.push(row(it, false)));
  if (!items.length) nodes.push(el('div', { class: 'empty' }, q ? 'Keine Treffer.' : 'Keine Einträge.'));
  if (items.length > MAX) nodes.push(el('div', { class: 'empty small' }, `${items.length - MAX} weitere – Suche eingrenzen.`));
  root.replaceChildren(...nodes);
}

function row(it, isMatch) {
  const act = (label, title, fn) =>
    el(
      'button',
      {
        class: 'icon',
        title,
        onclick: (e) => {
          e.stopPropagation();
          fn();
        },
      },
      label,
    );
  const getField = (pick) => send('get', { id: it.id }).then((r) => pick(r.item));
  const quick = (data && data.settings ? data.settings.quickCopy !== false : true) && !it.reprompt && !it.deleted && it.type === 1;
  return el(
    'div',
    {
      class: 'row',
      title: isMatch ? 'Klicken zum Ausfüllen' : '',
      onclick: () => (isMatch ? doFill(it) : viewItem(it.id)),
    },
    el('div', { class: 'badge' }, BADGE[it.type] || '?'),
    el(
      'div',
      { class: 'txt' },
      el('div', { class: 'name' }, it.name, it.fav && el('span', { class: 'star' }, ' ★')),
      el('div', { class: 'sub' }, it.sub || TYPE[it.type] || ''),
    ),
    el(
      'div',
      { class: 'acts' },
      quick && it.user && act(icon('user'), 'Benutzername kopieren', () => copy(getField((v) => v.login.username), 'Benutzername')),
      quick && it.pass && act(icon('key'), 'Passwort kopieren', () => copy(getField((v) => v.login.password), 'Passwort')),
      quick && it.totp && act(icon('clock'), 'TOTP-Code kopieren', () => copy(send('totp', { id: it.id }).then((r) => r.totp.code), 'Code')),
      isMatch && act(icon('chevron'), 'Details', () => viewItem(it.id)),
    ),
  );
}

async function doFill(it) {
  try {
    if (!(await guard(it))) return;
    if (!tab) throw new Error('Kein aktiver Tab');
    let r;
    try {
      r = await send('fill', { id: it.id, tabId: tab.id, url: tab.url });
    } catch (e) {
      if (e.code !== 'insecure') throw e;
      if (!confirm('Diese Seite nutzt eine unverschlüsselte Verbindung (http), der Eintrag ist für https gespeichert. Trotzdem ausfüllen?')) return;
      r = await send('fill', { id: it.id, tabId: tab.id, url: tab.url, allowHttp: true });
    }
    if (!r.filled) return toast('Keine passenden Felder gefunden');
    const autoCopy = !data || !data.settings || data.settings.autoCopyTotp !== false;
    if (r.totp && autoCopy) await copy(r.totp, 'Ausgefüllt – TOTP-Code');
    window.close();
  } catch (e) {
    toast(e.message);
  }
}
