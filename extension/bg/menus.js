'use strict';

// Kontextmenü: Login ausfüllen, dazu – nur solange entsperrt – Untermenüs mit Identitäten und Karten
// (wie bei Bitwarden). Namen der Einträge erscheinen also nie im Menü, solange der Tresor gesperrt ist.
let menuTimer = null;
function scheduleMenus() {
  clearTimeout(menuTimer);
  menuTimer = setTimeout(() => setupMenus().catch(() => {}), 150);
}

async function setupMenus() {
  if (!browser.contextMenus) return;
  const make = (o) =>
    new Promise((res) => {
      try {
        browser.contextMenus.create(o, () => res());
      } catch {
        res();
      }
    });
  let groups = [];
  if (await getSession().catch(() => null)) {
    const all = (await getViews().catch(() => ({ ciphers: [] }))).ciphers.filter((v) => !v.deletedDate).sort(byName);
    groups = [
      ['identity', 'RustWarden: Identität ausfüllen', all.filter((v) => v.type === 4)],
      ['card', 'RustWarden: Karte ausfüllen', all.filter((v) => v.type === 3)],
    ].filter((g) => g[2].length);
  }
  await browser.contextMenus.removeAll();
  await make({ id: 'fill', title: 'RustWarden: Login ausfüllen', contexts: ['editable', 'page'] });
  for (const [kind, title, items] of groups) {
    await make({ id: kind, title, contexts: ['editable', 'page'] });
    for (const v of items.slice(0, 25)) {
      const sub = subtitle(v);
      const label = (v.name || '(ohne Namen)') + (sub && sub !== v.name ? ' – ' + sub : '');
      await make({ id: `${kind}:${v.id}`, parentId: kind, title: label.slice(0, 60), contexts: ['editable', 'page'] });
    }
  }
}

// Identität/Karte aus dem Kontextmenü ausfüllen. Einträge mit Master-Passwort-Abfrage → Popup.
async function fillFromMenu(id, tab) {
  if (!tab) return;
  if (!(await getSession())) return browser.action.openPopup();
  const v = await getView(id);
  if (v.reprompt === 1 || (v.type !== 3 && v.type !== 4)) return browser.action.openPopup();
  await fill(id, tab.id, tab.url);
  await touch();
}
browser.runtime.onInstalled.addListener(scheduleMenus);
browser.runtime.onStartup.addListener(scheduleMenus);
// Nach einem Browser-Neustart sind die Sitzungen weg – bei Timeout-Aktion „Abmelden“ heißt das: abmelden.
browser.runtime.onStartup.addListener(async () => {
  if ((await settings()).timeoutAction === 'logout') await logoutAll().catch(() => {});
});
if (browser.contextMenus) {
  browser.contextMenus.onClicked.addListener((info, tab) => {
    const mid = String(info.menuItemId);
    if (mid === 'fill') autofillTab(tab).catch(() => {});
    else if (/^(identity|card):/.test(mid)) fillFromMenu(mid.slice(mid.indexOf(':') + 1), tab).catch(() => {});
  });
}
