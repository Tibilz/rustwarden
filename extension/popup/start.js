'use strict';

// ---------- Start ----------

async function start() {
  try {
    try {
      applyTheme(((await browser.storage.local.get('settings')).settings || {}).theme);
    } catch {}
    data = null;
    tab = null;
    verified.clear();
    if (!inTab) {
      try {
        [tab] = await browser.tabs.query({ active: true, currentWindow: true });
      } catch {}
    }
    const st = await send('status');
    if (st.state === 'unlocked') {
      await viewMain();
      const route = inTab ? location.hash.slice(5).split('/') : [];
      if (route[0]) history.replaceState(null, '', '#tab');
      if (route[0] === 'item' && route[1]) await viewItem(route[1]);
      else if (route[0] === 'sends') await viewSends();
      else if (route[0] === 'settings') await viewSettings();
    } else if (st.state === 'locked') viewLocked(st);
    else if (st.state === 'twoFactor') viewTwoFactor(st);
    else if (st.state === 'newDevice') viewNewDevice();
    else viewLogin();
  } catch (e) {
    render(el('main', {}, el('p', { class: 'error' }, e.message), el('button', { onclick: start }, 'Erneut versuchen')));
  }
}

browser.runtime.onMessage.addListener((m) => {
  // Nach Hintergrund-Sync die Liste aktualisieren, falls sie gerade sichtbar ist.
  if (m && m.evt === 'synced' && app.querySelector('.chips')) viewMain().catch(() => {});
  // Gesperrt/abgemeldet (Timer, anderes Fenster): angezeigte Daten sofort verwerfen.
  if (m && m.evt === 'locked') start();
});

start();
