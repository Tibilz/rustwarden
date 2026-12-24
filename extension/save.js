// „Speichern?“-Hinweis: läuft als iframe der Erweiterung in der Webseite. Die Seite kann den Inhalt nicht lesen.
'use strict';
(async () => {
  const token = location.hash.slice(1);
  const box = document.getElementById('box');
  const tell = (m) => parent.postMessage(m, '*');
  const close = () => tell({ rw: 'close' });
  const send = (cmd, extra) => browser.runtime.sendMessage({ cmd, token, ...(extra || {}) });
  const el = (tag, cls, ...kids) => {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    e.append(...kids);
    return e;
  };
  const size = () => tell({ rw: 'size', h: document.documentElement.scrollHeight });
  browser.runtime.onMessage.addListener((m) => void (m && m.evt === 'locked' && close()));

  const info = await send('saveInfo').catch(() => null);
  if (!info || !info.ok || info.kind === 'none') return close();

  const error = el('p', 'error');
  const act = async (action) => {
    error.textContent = '';
    for (const b of box.querySelectorAll('button')) b.disabled = true;
    const r = await send('saveAct', { action, ts: info.ts }).catch(() => null);
    if (r && r.ok) {
      if (action !== 'save') return close();
      box.replaceChildren(el('p', '', 'Gespeichert ✓'));
      size();
      setTimeout(close, 1200);
      return;
    }
    for (const b of box.querySelectorAll('button')) b.disabled = false;
    error.textContent = (r && r.error) || 'RustWarden nicht erreichbar';
    size();
  };
  const button = (label, action, cls, title) => {
    const b = el('button', cls, label);
    if (title) b.title = title;
    b.onclick = guarded(() => act(action));
    return b;
  };
  const x = button('✕', 'dismiss', '', 'Jetzt nicht');
  x.setAttribute('aria-label', 'Jetzt nicht');
  box.append(
    el('div', 'top', el('h1', '', 'Rust', el('span', '', 'Warden')), x),
    el('p', 'name', info.kind === 'update' ? `Passwort für „${info.name}“ aktualisieren?` : `Login für ${info.host} speichern?`),
    el('p', 'muted name', info.username || ''),
    error,
    el('div', 'btns', button(info.kind === 'update' ? 'Aktualisieren' : 'Speichern', 'save', 'primary'), button('Nie für diese Seite', 'never', '')),
  );
  size();
})();
