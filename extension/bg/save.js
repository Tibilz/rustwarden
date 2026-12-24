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
