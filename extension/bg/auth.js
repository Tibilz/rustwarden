'use strict';

// ---------- Auth ----------

function tokenRequest(server, form) {
  return http(urls(server).id + '/connect/token', {
    method: 'POST',
    headers: { ...HEAD, 'Content-Type': 'application/x-www-form-urlencoded; charset=utf-8' },
    body: new URLSearchParams(form).toString(),
  });
}

async function login(m) {
  let p;
  if (m.password) {
    const email = String(m.email || '').trim().toLowerCase();
    if (!email) throw new Error('E-Mail fehlt');
    const pre = await http(urls(m.server).id + '/accounts/prelogin', {
      method: 'POST',
      headers: { ...HEAD, 'Content-Type': 'application/json' },
      body: JSON.stringify({ email }),
    });
    if (!pre.ok) throw new Error(errText(pre.body, pre.status));
    const kdf = {
      kdf: pre.body.kdf ?? 0,
      kdfIterations: pre.body.kdfIterations,
      kdfMemory: pre.body.kdfMemory,
      kdfParallelism: pre.body.kdfParallelism,
    };
    const c = await core();
    const k = JSON.parse(c.derive_keys(email, m.password, JSON.stringify(kdf)));
    p = { server: m.server, email, kdf, masterKey: k.masterKey, hash: k.hash, ts: Date.now() };
  } else {
    p = await sget('pendingLogin');
    if (!p || Date.now() - p.ts > 600000) {
      await S.remove('pendingLogin');
      throw new Error('Anmeldung abgelaufen, bitte erneut beginnen');
    }
  }

  const form = {
    grant_type: 'password',
    username: p.email,
    password: p.hash,
    scope: 'api offline_access',
    client_id: 'browser',
    deviceType: DEVICE.type,
    deviceIdentifier: await deviceId(),
    deviceName: DEVICE.name,
  };
  const remembered = ((await lget('remember')) || {})[accountId(p)];
  if (m.twoFactor) {
    form.twoFactorProvider = String(m.twoFactor.provider);
    form.twoFactorToken = String(m.twoFactor.token).replace(/\s+/g, '');
    form.twoFactorRemember = m.twoFactor.remember ? '1' : '0';
  } else if (remembered) {
    form.twoFactorProvider = '5';
    form.twoFactorToken = remembered;
    form.twoFactorRemember = '0';
  }
  if (m.newDeviceOtp) form.newDeviceOtp = String(m.newDeviceOtp).trim();

  const res = await tokenRequest(p.server, form);
  const b = res.body || {};
  if (!res.ok) {
    const providers = b.twoFactorProviders2 || b.twoFactorProviders;
    if (providers) {
      p.providers = Array.isArray(providers) ? providers.map(String) : Object.keys(providers);
      p.emailHint = (b.twoFactorProviders2 && b.twoFactorProviders2['1'] && b.twoFactorProviders2['1'].email) || '';
      p.step = 'twoFactor';
      await S.set({ pendingLogin: p });
      if (m.twoFactor) throw new Error('Code ungültig');
      return { step: 'twoFactor', providers: p.providers, emailHint: p.emailHint };
    }
    const msg = errText(b, res.status);
    if (/new device verification/i.test(msg)) {
      p.step = 'newDevice';
      await S.set({ pendingLogin: p });
      if (m.newDeviceOtp) throw new Error('Code ungültig');
      return { step: 'newDevice' };
    }
    throw new Error(/invalid_grant|username or password/i.test(msg) ? 'E-Mail oder Master-Passwort falsch' : msg);
  }

  if (b.twoFactorToken) {
    const r = (await lget('remember')) || {};
    r[accountId(p)] = b.twoFactorToken;
    await L.set({ remember: r });
  }
  const prev = await aid();
  const id = accountId(p);
  const list = (await accountList()).filter((a) => a.id !== id);
  list.push({ id, email: p.email, server: p.server });
  activeId = id;
  dropViews();
  await L.set({ active: id, accounts: list });
  await aset({
    account: {
      email: p.email,
      server: p.server,
      kdf: p.kdf,
      tokens: { access: b.access_token, refresh: b.refresh_token, exp: Date.now() + (b.expires_in || 3600) * 1000 },
    },
  }, id);
  try {
    await sync(id);
    const c = await core();
    await setSession(c.open_session(p.masterKey, JSON.stringify(await aget('profile', id))), id);
  } catch (e) {
    await logout(id);
    if (prev && prev !== id) await switchTo(prev).catch(() => {});
    throw e;
  }
  await S.remove('pendingLogin');
  await touch();
  return { step: 'done' };
}

const accountId = (p) => p.email + '|' + (p.server.region === 'self' ? serverBase(p.server) : p.server.region || 'us');

async function sendEmailCode() {
  const p = await sget('pendingLogin');
  if (!p) throw new Error('Anmeldung abgelaufen');
  const r = await http(urls(p.server).api + '/two-factor/send-email-login', {
    method: 'POST',
    headers: { ...HEAD, 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: p.email, masterPasswordHash: p.hash, deviceIdentifier: await deviceId() }),
  });
  if (!r.ok) throw new Error(errText(r.body, r.status));
  return {};
}

async function needAccount(id) {
  id ??= await aid();
  const acc = id && (await aget('account', id));
  if (!acc) throw new Error('Nicht angemeldet');
  return acc;
}

const refreshing = {}; // Konto → laufende Token-Erneuerung
async function accessToken(force, id) {
  const acc = await needAccount(id);
  if (!force && Date.now() < acc.tokens.exp - 60000) return acc.tokens.access;
  // Parallele Aufrufe teilen sich einen Refresh (sonst kann ein rotiertes Refresh-Token zum Logout führen).
  return (refreshing[id] ??= refreshToken(acc, id).finally(() => delete refreshing[id]));
}

async function refreshToken(acc, id) {
  const res = await tokenRequest(acc.server, {
    grant_type: 'refresh_token',
    client_id: 'browser',
    refresh_token: acc.tokens.refresh,
  });
  if (!res.ok) {
    if (res.status === 400 || res.status === 401) {
      await logout(id);
      throw new Error('Sitzung abgelaufen, bitte neu anmelden');
    }
    throw new Error(errText(res.body, res.status));
  }
  acc.tokens = {
    access: res.body.access_token,
    refresh: res.body.refresh_token || acc.tokens.refresh,
    exp: Date.now() + (res.body.expires_in || 3600) * 1000,
  };
  await exclusive(async () => {
    if (await hasAccount(id)) await aset({ account: acc }, id);
  });
  return acc.tokens.access;
}

async function api(path, method = 'GET', body, id) {
  id ??= await aid();
  const acc = await needAccount(id);
  const form = typeof FormData !== 'undefined' && body instanceof FormData;
  const call = async (force) =>
    http(urls(acc.server).api + path, {
      method,
      headers: {
        ...HEAD,
        Authorization: 'Bearer ' + (await accessToken(force, id)),
        ...(body && !form ? { 'Content-Type': 'application/json' } : {}),
      },
      body: body ? (form ? body : JSON.stringify(body)) : undefined,
    });
  let res = await call(false);
  if (res.status === 401) res = await call(true);
  if (!res.ok) throw new Error(errText(res.body, res.status));
  return res.body;
}

async function unlockWith(password, id) {
  const acc = await needAccount(id);
  const c = await core();
  const k = JSON.parse(c.derive_keys(acc.email, password, JSON.stringify(acc.kdf)));
  return c.open_session(k.masterKey, JSON.stringify(await aget('profile', id)));
}

// Sperrt immer alle Konten – sonst bliebe ein anderes entsperrtes Konto ohne Sperr-Timer zurück.
async function lock() {
  dropViews();
  for (const a of await accountList()) await S.remove('s:' + a.id);
  dropViews(); // auch verwerfen, was zwischen den beiden Schritten noch entschlüsselt wurde
  await S.remove(['pendingSave', 'pendingLogin', 'lockAt']);
  await browser.alarms.clear('lock');
  setBadge('');
  notifyLocked();
  scheduleMenus();
}

function notifyLocked() {
  try {
    browser.runtime.sendMessage({ evt: 'locked' }).catch(() => {});
  } catch {}
}

async function logout(id) {
  id ??= await aid();
  dropViews();
  if (id) await S.remove(['s:' + id, 'pin:' + id]);
  await exclusive(async () => {
    const list = (await accountList()).filter((a) => a.id !== id);
    // Ein anderes aktives Konto bleibt aktiv (z. B. wenn die Sitzung eines Kontos im Hintergrund abläuft).
    const active = await aid();
    activeId = list.some((a) => a.id === active) ? active : list.length ? list[0].id : '';
    await L.set({ accounts: list, active: activeId });
    if (!id) return;
    const all = await L.get(null);
    await L.remove(Object.keys(all).filter((k) => k.startsWith(`a:${id}:`)));
    const r = (await lget('remember')) || {};
    if (id in r) {
      delete r[id];
      await L.set({ remember: r });
    }
  });
  if (id) native({ cmd: 'bioDelete', account: id }).catch(() => {});
  dropViews();
  await S.remove('pendingSave');
  setBadge('');
  notifyLocked();
  scheduleMenus();
}

async function switchTo(id) {
  if (!(await accountList()).some((a) => a.id === id)) throw new Error('Konto unbekannt');
  activeId = id;
  dropViews();
  await L.set({ active: id });
  await S.remove('pendingSave');
  setBadge('');
  scheduleMenus();
}

async function touch() {
  const { timeout } = await settings();
  if (timeout > 0) {
    browser.alarms.create('lock', { delayInMinutes: timeout });
    await S.set({ lockAt: Date.now() + timeout * 60000 });
  } else {
    await browser.alarms.clear('lock');
    await S.remove('lockAt');
  }
}

// Sperrfrist abgelaufen oder Bildschirm gesperrt: je nach Einstellung sperren oder abmelden.
async function onTimeout() {
  await S.remove('lockAt');
  if ((await settings()).timeoutAction === 'logout') await logoutAll();
  else await lock();
}

function setBadge(text, tabId) {
  try {
    browser.action.setBadgeText(tabId ? { text, tabId } : { text });
  } catch {}
}

// ---------- PIN / Touch ID ----------

async function pinKey(pin, id) {
  const acc = await needAccount(id);
  const c = await core();
  return c.stretch_key(JSON.parse(c.derive_keys(acc.email, 'pin:' + pin, JSON.stringify(acc.kdf))).masterKey);
}

// Standard wie bei Bitwarden: der PIN-geschützte Schlüssel liegt nur im Arbeitsspeicher
// (storage.session) – nach einem Browser-Neustart ist das Master-Passwort nötig. Auf der Festplatte
// (storage.local) nur auf ausdrücklichen Wunsch, dann mit längerer PIN, weil sie offline angreifbar ist.
async function pinBlob() {
  return (await aget('pin')) || (await sget('pin:' + (await aid())));
}

async function clearPin() {
  await adel('pin');
  await S.remove('pin:' + (await aid()));
}

async function setPin(m) {
  const session = await needSession();
  const persist = m.persist === true;
  const min = persist ? 8 : 4;
  if (typeof m.pin !== 'string' || m.pin.length < min) throw new Error(`Die PIN braucht mindestens ${min} Zeichen`);
  const c = await core();
  const blob = c.text_encrypt(await pinKey(m.pin), session);
  await clearPin();
  if (persist) await aset({ pin: blob });
  else await S.set({ ['pin:' + (await aid())]: blob });
  await adel('pinFail');
  return {};
}

async function unlockPin(m) {
  const id = await aid();
  const blob = await pinBlob();
  if (!blob) throw new Error('Keine PIN eingerichtet');
  const c = await core();
  let session;
  try {
    session = c.text_decrypt(await pinKey(String(m.pin || ''), id), blob);
  } catch {
    // Zähler auf der Festplatte: ein Browser-Neustart setzt ihn nicht zurück.
    const n = ((await aget('pinFail')) || 0) + 1;
    await aset({ pinFail: n });
    if (n >= 5) {
      await clearPin();
      await adel('pinFail');
      throw new Error('Zu viele Fehlversuche – PIN entfernt, bitte Master-Passwort verwenden');
    }
    throw new Error(`Falsche PIN (${5 - n} Versuche übrig)`);
  }
  await adel('pinFail');
  await afterUnlock(session, id);
  return {};
}

async function bioEnable() {
  const session = await needSession();
  const avail = await native({ cmd: 'bioAvailable' });
  if (!avail.ok) throw new Error('Touch ID ist auf diesem Mac nicht verfügbar');
  const c = await core();
  const secret = c.random_b64(64);
  await native({ cmd: 'bioStore', account: await aid(), secret });
  await aset({ bio: c.text_encrypt(secret, session) });
  return {};
}

async function unlockBio() {
  const id = await aid();
  const blob = await aget('bio');
  if (!blob) throw new Error('Touch ID ist nicht eingerichtet');
  const r = await native({ cmd: 'bioGet', account: id });
  const c = await core();
  let session;
  try {
    session = c.text_decrypt(r.secret, blob);
  } catch {
    await adel('bio');
    throw new Error('Touch-ID-Schlüssel passt nicht mehr – bitte neu einrichten');
  }
  await afterUnlock(session, id);
  return {};
}

async function afterUnlock(session, id) {
  await setSession(session, id);
  dropViews();
  scheduleMenus();
  await touch();
  syncInBackground();
}
