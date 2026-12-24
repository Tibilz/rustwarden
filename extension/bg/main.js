'use strict';

// ---------- Nachrichten ----------

const handlers = {
  async status() {
    const accounts = (await accountList()).map((a) => ({ id: a.id, email: a.email, server: a.server }));
    // Eine angefangene Anmeldung (2FA/Gerätebestätigung) hat Vorrang – auch beim Hinzufügen eines weiteren Kontos.
    const p = await sget('pendingLogin');
    if (p && p.step && Date.now() - p.ts < 600000) {
      return { state: p.step, providers: p.providers || [], emailHint: p.emailHint || '', email: p.email, accounts };
    }
    const acc = (await aid()) && (await aget('account'));
    if (!acc) return { state: 'loggedOut', accounts };
    return {
      state: (await getSession()) ? 'unlocked' : 'locked',
      email: acc.email,
      active: await aid(),
      accounts,
      hasPin: !!(await pinBlob()),
      pinPersist: !!(await aget('pin')),
      hasBio: !!(await aget('bio')),
      bioSupported: NATIVE,
      bioAuto: (await settings()).bioAutoPrompt !== false,
    };
  },
  login,
  emailCode: sendEmailCode,
  async cancelLogin() {
    await S.remove('pendingLogin');
    return {};
  },
  async unlock(m) {
    const id = await aid();
    await afterUnlock(await unlockWith(m.password, id), id);
    return {};
  },
  unlockPin,
  unlockBio,
  setPin,
  async clearPin() {
    await clearPin();
    return {};
  },
  bioEnable,
  async bioDisable() {
    await adel('bio');
    native({ cmd: 'bioDelete', account: await aid() }).catch(() => {});
    return {};
  },
  async verify(m) {
    await unlockWith(m.password);
    return {};
  },
  async lock() {
    await lock();
    return {};
  },
  async logout() {
    await logout();
    return {};
  },
  async switchAccount(m) {
    await switchTo(m.id);
    return {};
  },
  async sync() {
    await sync();
    return {};
  },
  async list(m) {
    const v = await getViews();
    const last = (await aget('lastSync')) || 0;
    if (Date.now() - last > 30 * 60000) syncInBackground();
    let sug = { list: [], others: [], remembered: null };
    if (m.url) sug = await suggestionsFor(m.url);
    const profile = (await aget('profile')) || {};
    return {
      items: v.ciphers.map(slim).sort((a, b) => a.name.localeCompare(b.name)),
      matchIds: sug.list.map((x) => x.id),
      otherMatchIds: sug.others.map((x) => x.id),
      rememberedId: sug.remembered,
      folders: v.folders,
      collections: v.collections,
      orgs: (profile.organizations || []).map((o) => ({ id: o.id, name: o.name })),
      pending: await evalPending().catch(() => null),
      lastSync: last,
      settings: await settings(),
    };
  },
  async get(m) {
    return { item: await getView(m.id) };
  },
  async totp(m) {
    return { totp: await totpFor(await getView(m.id)) };
  },
  async fill(m) {
    // Die Seite muss noch die sein, die das Popup angezeigt hat.
    const t = await browser.tabs.get(m.tabId).catch(() => null);
    const url = (t && t.url) || m.url;
    if (!url || (m.url && new URL(m.url).origin !== new URL(url).origin)) throw new Error('Die Seite hat sich geändert');
    const r = await fill(m.id, m.tabId, url, { allowHttp: m.allowHttp === true });
    if (r.filled) await rememberHost(url, m.id).catch(() => {});
    return r;
  },
  async forgetHost(m) {
    const host = hostOf(m.url);
    const map = await hostMap();
    if (host && host in map) {
      delete map[host];
      await saveHostMap(map);
    }
    return {};
  },
  async forgetAllHosts() {
    await adel('hosts');
    return {};
  },
  async save(m) {
    return saveCipher(m.view);
  },
  async remove(m) {
    return deleteCipher(m.id);
  },
  async restore(m) {
    return restoreCipher(m.id);
  },
  async folder(m) {
    return createFolder(m.name);
  },
  attGet,
  attAdd,
  attDel,
  sends: sendsList,
  sendSave,
  sendDelete,
  export: exportVault,
  import: importVault,
  async generate(m) {
    const c = await core();
    return { value: c.generate(JSON.stringify(m.opts || {})) };
  },
  async pendingAccept(m) {
    return acceptPending(m.ts);
  },
  async neverDomain() {
    const p = await sget('pendingSave');
    if (p) {
      const host = new URL(p.url).hostname;
      const st = await settings();
      if (!st.neverDomains.includes(host)) await L.set({ settings: { ...st, neverDomains: [...st.neverDomains, host] } });
    }
    await S.remove('pendingSave');
    setBadge('');
    return {};
  },
  async pendingDismiss() {
    await S.remove('pendingSave');
    setBadge('');
    return {};
  },
  async copied(m) {
    const { clipClear } = await settings();
    if (clipClear > 0 && m.hash) {
      await S.set({ clip: m.hash });
      browser.alarms.create('clip', { delayInMinutes: Math.max(0.5, clipClear / 60) });
    }
    return {};
  },
  async getSettings() {
    const acc = (await aid()) && (await aget('account'));
    return {
      settings: await settings(),
      lastSync: (await aget('lastSync')) || 0,
      account: acc && { email: acc.email, server: acc.server },
      active: await aid(),
      accounts: (await accountList()).map((a) => ({ id: a.id, email: a.email, server: a.server })),
      hasPin: !!(await pinBlob()),
      pinPersist: !!(await aget('pin')),
      hasBio: !!(await aget('bio')),
      bioSupported: NATIVE,
      idleSupported: !!browser.idle,
      rememberedHosts: Object.keys(await hostMap()).length,
    };
  },
  async setSettings(m) {
    const patch = { ...(m.settings || {}) };
    if ('neverDomains' in patch) {
      patch.neverDomains = [...new Set((patch.neverDomains || []).map((d) => String(d).trim().toLowerCase().replace(/^\*?\./, '')).filter(Boolean))];
    }
    if ('defaultMatch' in patch && ![0, 1, 2, 3, 4, 5].includes(patch.defaultMatch)) throw new Error('Ungültige Übereinstimmungserkennung');
    await L.set({ settings: { ...(await settings()), ...patch } });
    if (await getSession()) await touch();
    if ('passkeys' in patch) await syncPasskeyBridge();
    return {};
  },
  // --- aus dem Inline-Menü (iframe in der Webseite) ---
  async inlineList(m, sender) {
    await inlineAuth(m, sender);
    if (!(await getSession())) return { locked: true, items: [] };
    const items = (await suggestionsFor(sender.tab.url)).list
      .filter((v) => v.reprompt !== 1)
      .map((v) => ({ id: v.id, name: v.name || '', sub: subtitle(v) }));
    return { items };
  },
  async inlineFill(m, sender) {
    await inlineAuth(m, sender);
    // Nur Einträge, die zur Seite des Tabs passen – das iframe kann nichts anderes anfordern.
    const ok = (await matchesFor(sender.tab.url)).some((v) => v.id === m.id && v.reprompt !== 1);
    if (!ok) throw new Error('Eintrag passt nicht zu dieser Seite');
    await assertVisible(sender, 'inline');
    const r = await fill(m.id, sender.tab.id, sender.tab.url);
    if (r.filled) await rememberHost(sender.tab.url, m.id).catch(() => {});
    return r;
  },
  async openPopup() {
    await browser.action.openPopup();
    return {};
  },
  pkInfo,
  pkFinish,
  saveInfo,
  saveAct,
  health,
  healthLeaks,
};
// Fenster in der Seite weisen sich mit einem Zufalls-Token aus. Es gilt befristet und nur für das erste iframe,
// das es verwendet – eine Kopie, die die Seite selbst einbettet, wird abgewiesen.
async function frameAuth(key, m, sender, maxAge) {
  const t = await sget(key);
  if (!t || typeof m.token !== 'string' || t.token !== m.token || Date.now() - t.ts > maxAge) throw new Error('Nicht erlaubt');
  if (t.frameId === undefined) await S.set({ [key]: { ...t, frameId: sender.frameId } });
  else if (t.frameId !== sender.frameId) throw new Error('Nicht erlaubt');
  return t;
}
// Inline-Menü: Token, das unser Content-Script im Top-Frame des Tabs vergeben hat (5 Minuten gültig).
const inlineAuth = (m, sender) => frameAuth('inl:' + sender.tab.id, m, sender, 300000);

// Clickjacking: Vor jeder Aktion bestätigt das Content-Script, dass das Fenster sichtbar und unverdeckt ist.
async function assertVisible(sender, kind) {
  const r = await browser.tabs.sendMessage(sender.tab.id, { evt: 'frameCheck', kind }, { frameId: 0 }).catch(() => null);
  if (!r || !r.ok) throw new Error('Die Seite verdeckt oder verändert dieses Fenster – bitte das RustWarden-Symbol verwenden');
}

// Befehle, die unsere iframes innerhalb von Webseiten senden dürfen – und nur diese.
const FRAME_ONLY = new Set(['inlineList', 'inlineFill', 'pkInfo', 'pkFinish', 'saveInfo', 'saveAct']);
const FRAME_CMDS = new Set([...FRAME_ONLY, 'openPopup']);
// Befehle, die keine Nutzeraktivität bedeuten und daher den Sperr-Timer nicht verlängern
// (z. B. der TOTP-Countdown eines offenen Eintrags oder ein in die Seite eingebettetes Menü).
const PASSIVE = new Set(['lock', 'logout', 'status', 'totp', 'inlineList', 'pkInfo', 'saveInfo', 'openPopup', 'getSettings']);

function excluded(url, list) {
  let host;
  try {
    host = new URL(url).hostname;
  } catch {
    return true;
  }
  return (list || []).some((d) => host === d || host.endsWith('.' + d));
}

async function onSubmitted(m, sender) {
  const st = await settings();
  if ((!st.addPrompt && !st.updatePrompt) || !(await aid())) return;
  // URL vom Browser, nicht aus der Nachricht.
  const url = sender.url || (sender.tab && sender.tab.url) || '';
  if (typeof m.password !== 'string' || !m.password || m.password.length > 1000 || !/^https?:/.test(url)) return;
  if (excluded(url, st.neverDomains)) return;
  await S.set({
    pendingSave: {
      url,
      tabId: sender.tab ? sender.tab.id : undefined,
      username: String(m.username || '').slice(0, 500),
      password: m.password,
      oldPassword: String(m.oldPassword || '').slice(0, 1000),
      ts: Date.now(),
    },
  });
  if (!(await getSession())) return;
  const info = await evalPending().catch(() => null);
  if (info && st.saveBar && sender.tab) offerInPage(sender.tab.id, info.ts).catch(() => {});
}

// Optional (Einstellungen): Treffer-Zähler und Auto-Ausfüllen auf Seiten mit Passwortfeld.
async function onLoginPage(sender) {
  const s = await settings();
  if ((!s.badge && !s.autoFill) || !sender.tab || !(await getSession())) return;
  const m = (await suggestionsFor(sender.tab.url)).list;
  if (s.badge) setBadge(m.length ? String(m.length) : '', sender.tab.id);
  const usable = m.filter((v) => v.reprompt !== 1);
  if (s.autoFill && usable.length && /^https:/.test(sender.tab.url || '')) await fill(usable[0].id, sender.tab.id, sender.tab.url);
}

browser.runtime.onMessage.addListener((m, sender, respond) => {
  if (!m || !m.cmd || m.target === 'offscreen') return;
  // Volle Rechte nur für eigene Erweiterungsseiten (Popup bzw. Popup-im-Tab).
  const fromExt =
    sender.id === browser.runtime.id && (sender.url ? String(sender.url).startsWith(EXT) : !sender.tab);
  if (!fromExt) {
    if (!sender.tab) return;
    if ((m.cmd === 'pkBegin' || m.cmd === 'pkResult') && !sender.frameId) {
      (m.cmd === 'pkBegin' ? pkBegin : pkResult)(m, sender).then(respond, () => respond({ fallback: true }));
      return true;
    }
    if (m.cmd === 'inlineToken' && !sender.frameId && typeof m.token === 'string' && m.token.length <= 64) {
      S.set({ ['inl:' + sender.tab.id]: { token: m.token, ts: Date.now() } }).then(() => respond({}), () => respond({}));
      return true;
    }
    if (m.cmd === 'pageSettings') {
      const pick = (s) => ({ inline: !!s.inline, badge: !!s.badge, autoFill: !!s.autoFill });
      settings().then((s) => respond(pick(s)), () => respond(pick({})));
      return true;
    }
    if (m.cmd === 'submitted') onSubmitted(m, sender).catch(() => {});
    else if (m.cmd === 'loginPage') onLoginPage(sender).catch(() => {});
    return;
  }
  const embedded = !!sender.tab && !!sender.frameId; // unser iframe innerhalb einer Webseite
  const fn = handlers[m.cmd];
  if (!fn || (embedded && !FRAME_CMDS.has(m.cmd)) || (!embedded && FRAME_ONLY.has(m.cmd))) {
    respond({ ok: false, error: 'Unbekannter Befehl' });
    return;
  }
  (async () => {
    try {
      const r = (await fn(m, sender)) || {};
      if (!PASSIVE.has(m.cmd) && (await getSession())) touch().catch(() => {});
      respond({ ok: true, ...r });
    } catch (e) {
      respond({ ok: false, error: String((e && e.message) || e), code: (e && e.code) || undefined });
    }
  })();
  return true;
});

async function logoutAll() {
  for (const a of await accountList()) {
    await logout(a.id);
  }
}

browser.alarms.onAlarm.addListener(async (a) => {
  if (a.name === 'lock') {
    await onTimeout();
  } else if (a.name === 'clip') {
    const hash = await sget('clip');
    await S.remove('clip');
    if (hash && NATIVE) native({ cmd: 'clipClear', hash }).catch(() => {});
    else if (hash && CHROME) clearClipChrome().catch(() => {});
  }
});

if (browser.idle) {
  browser.idle.onStateChanged.addListener(async (state) => {
    if (state === 'locked' && (await settings()).lockOnIdle && (await getSession())) await onTimeout();
  });
}

// Chrome: Passkey-Brücke schon vor den Skripten der Seite laden – und nur, solange die Funktion an ist.
// (Safari: das Content-Script fügt sie ein.)
async function syncPasskeyBridge() {
  if (!CHROME) return;
  const on = (await settings()).passkeys !== false;
  const have = (await browser.scripting.getRegisteredContentScripts({ ids: ['passkeys'] })).length > 0;
  if (on === have) return;
  if (!on) return browser.scripting.unregisterContentScripts({ ids: ['passkeys'] });
  await browser.scripting.registerContentScripts([
    { id: 'passkeys', js: ['passkey-page.js'], matches: ['http://*/*', 'https://*/*'], runAt: 'document_start', world: 'MAIN' },
  ]);
}
browser.runtime.onInstalled.addListener(() => syncPasskeyBridge().catch(() => {}));
browser.runtime.onStartup.addListener(() => syncPasskeyBridge().catch(() => {}));

// Chrome: Service Worker haben keinen Zugriff auf die Zwischenablage – kurz ein Offscreen-Dokument öffnen.
async function clearClipChrome() {
  if (!browser.offscreen) return;
  try {
    await browser.offscreen.createDocument({
      url: 'offscreen.html',
      reasons: ['CLIPBOARD'],
      justification: 'Kopiertes Passwort nach Ablauf der Frist aus der Zwischenablage löschen',
    });
  } catch {} // existiert schon
  try {
    await browser.runtime.sendMessage({ target: 'offscreen', cmd: 'clearClipboard' });
  } finally {
    await browser.offscreen.closeDocument().catch(() => {});
  }
}

browser.commands.onCommand.addListener((cmd) => {
  if (cmd !== 'autofill') return;
  browser.tabs
    .query({ active: true, currentWindow: true })
    .then(([tab]) => autofillTab(tab))
    .catch(() => {});
});
