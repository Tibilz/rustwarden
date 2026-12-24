'use strict';

// ---------- Erkannte Logins (Speichern/Aktualisieren) ----------

async function evalPending() {
  const p = await sget('pendingSave');
  if (!p) return null;
  const drop = async () => {
    await S.remove('pendingSave');
    setBadge('');
    return null;
  };
  if (Date.now() - p.ts > 600000) return drop();
  const logins = await matchesFor(p.url);
  const u = (p.username || '').toLowerCase();
  const userOf = (v) => (v.login.username || '').toLowerCase();
  if (logins.some((v) => v.login.password === p.password && (!u || userOf(v) === u))) return drop();
  const host = new URL(p.url).hostname;
  // Passwort-ändern-Seiten zeigen oft keinen Benutzernamen: dann über das bisherige Passwort zuordnen.
  const byOld = p.oldPassword ? logins.filter((v) => v.login.password === p.oldPassword) : [];
  const hit = u ? logins.find((v) => userOf(v) === u) : byOld.length === 1 ? byOld[0] : logins.length === 1 ? logins[0] : null;
  const st = await settings();
  if (hit ? !st.updatePrompt : !st.addPrompt) return drop();
  setBadge('+');
  return hit
    ? { kind: 'update', id: hit.id, name: hit.name, host, username: p.username, ts: p.ts }
    : { kind: 'new', host, username: p.username, ts: p.ts };
}

// `ts` identifiziert die Abfrage, die das Popup angezeigt hat: wurde sie inzwischen (z. B. von einem
// anderen Tab) ersetzt, wird nichts gespeichert.
async function acceptPending(ts) {
  const p = await sget('pendingSave');
  const info = await evalPending();
  if (!p || !info) return {};
  if (p.ts !== ts) throw new Error('Die Speichern-Abfrage hat sich geändert – bitte erneut prüfen');
  if (info.kind === 'update') {
    const v = structuredClone(await getView(info.id));
    v.login.password = p.password;
    await saveCipher(v);
  } else {
    const url = new URL(p.url);
    await saveCipher({
      type: 1,
      name: url.hostname.replace(/^www\./, ''),
      login: { username: p.username || null, password: p.password, uris: [{ uri: url.origin, match: null }] },
    });
  }
  await S.remove('pendingSave');
  setBadge('');
  return {};
}

// ---------- „Speichern?“ auf der Seite ----------

// Nach dem Absenden lädt die Seite meist neu. Einige Sekunden lang nachsehen und den Hinweis anzeigen, sobald
// die (neue) Seite steht – ohne Listener, der die Erweiterung bei jedem Seitenaufruf wecken würde.
async function offerInPage(tabId, ts) {
  const ask = (m) => browser.tabs.sendMessage(tabId, { evt: 'saveBar', ...m }, { frameId: 0 }).catch(() => null);
  for (let i = 0; i < 24; i++) {
    await new Promise((r) => setTimeout(r, 500));
    const p = await sget('pendingSave');
    if (!p || p.ts !== ts || !(await getSession())) return;
    const tab = await browser.tabs.get(tabId).catch(() => null);
    if (!tab) return;
    if (tab.status && tab.status !== 'complete') continue;
    const r = await ask({});
    if (!r || r.has) continue;
    const token = crypto.randomUUID();
    await S.set({ ['sav:' + tabId]: { token, ts: Date.now() } });
    await ask({ token });
  }
}

const saveAuth = (m, sender) => frameAuth('sav:' + sender.tab.id, m, sender, 600000);

async function saveInfo(m, sender) {
  await saveAuth(m, sender);
  await needSession();
  const p = await sget('pendingSave');
  return (p && p.tabId === sender.tab.id && (await evalPending())) || { kind: 'none' };
}

async function saveAct(m, sender) {
  await saveAuth(m, sender);
  const p = await sget('pendingSave');
  if (!p || p.ts !== m.ts) throw new Error('Die Speichern-Abfrage hat sich geändert');
  if (m.action === 'save') {
    await assertVisible(sender, 'save');
    await acceptPending(m.ts);
  } else if (m.action === 'never') await handlers.neverDomain();
  else await handlers.pendingDismiss();
  return {};
}
