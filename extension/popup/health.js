'use strict';

// ---------- Passwort-Check ----------

async function viewHealth() {
  const r = await send('health');
  if (!data) await loadList();
  const byId = new Map(data.items.map((i) => [i.id, i]));
  const rows = (ids) => ids.map((id) => byId.get(id)).filter(Boolean).map((it) => row(it, false));
  const section = (title, hint, content) => [
    el('div', { class: 'section' }, title),
    content.length ? content : el('div', { class: 'empty small' }, hint),
  ];
  const leakBox = el('div');
  const btn = el('button', { class: 'primary' }, 'Auf Datenlecks prüfen');
  btn.addEventListener(
    'click',
    busy(btn, async () => {
      const { leaked } = await send('healthLeaks');
      const ids = Object.keys(leaked).sort((a, b) => leaked[b] - leaked[a]);
      leakBox.replaceChildren(...section(`In Datenlecks gefunden (${ids.length})`, 'Keines deiner Passwörter ist bekannt geworden.', rows(ids)).flat());
    }),
  );
  leakBox.append(
    el('div', { class: 'section' }, 'Datenlecks'),
    el(
      'div',
      { class: 'pad' },
      el('p', { class: 'muted small' }, 'Fragt den Dienst „Have I Been Pwned“. Er erhält nur die ersten fünf Zeichen eines Hashs je Passwort, nie das Passwort oder den ganzen Hash.'),
      btn,
    ),
  );
  const reused = r.reused.flatMap((ids, i) => [el('div', { class: 'muted small group-head' }, `Gruppe ${i + 1} · ${ids.length} Einträge mit demselben Passwort`), ...rows(ids)]);
  render(
    header('Passwort-Check', { back: () => viewSettings() }),
    el(
      'main',
      { class: 'flush' },
      leakBox,
      section(`Mehrfach verwendet (${r.reused.reduce((n, ids) => n + ids.length, 0)})`, 'Jedes Passwort wird nur einmal verwendet.', reused),
      section(`Schwach (${r.weak.length})`, 'Keine schwachen Passwörter gefunden.', rows(r.weak)),
      el('div', { class: 'empty small' }, `${r.checked} ${r.checked === 1 ? 'Login' : 'Logins'} geprüft. Die Stärke ist eine Schätzung.`),
    ),
  );
}
