'use strict';

// ---------- Tresor ----------

async function sync(id) {
  id ??= await aid();
  // Wird der Tresor lokal geändert, während die Antwort unterwegs ist, wäre sie veraltet: erneut abrufen.
  for (let i = 0; i < 3; i++) {
    const rev = vaultRev[id];
    const d = await api('/sync', 'GET', undefined, id);
    const done = await exclusive(async () => {
      if (!(await hasAccount(id))) return true; // inzwischen abgemeldet
      if (vaultRev[id] !== rev) return false;
      await storeSync(d, id);
      return true;
    });
    if (done) return;
  }
  throw new Error('Der Tresor wurde währenddessen geändert – bitte erneut synchronisieren');
}

async function storeSync(d, id) {
  const p = d.profile || {};
  const profile = {
    id: p.id,
    email: p.email,
    key: p.key,
    privateKey: p.privateKey,
    organizations: (p.organizations || []).map((o) => ({ id: o.id, name: o.name, key: o.key })),
  };
  const eq = [];
  const dom = d.domains || {};
  for (const g of dom.equivalentDomains || []) eq.push(g);
  for (const g of dom.globalEquivalentDomains || []) if (!g.excluded) eq.push(g.domains);
  await aset({
    profile,
    eq,
    vault: JSON.stringify({
      ciphers: d.ciphers || [],
      folders: d.folders || [],
      collections: d.collections || [],
      sends: d.sends || [],
    }),
    lastSync: Date.now(),
  }, id);
  dropViews();
  scheduleMenus();
}

function syncInBackground() {
  sync()
    .then(() => browser.runtime.sendMessage({ evt: 'synced' }))
    .catch(() => {});
}

async function getViews() {
  const id = await aid();
  const session = await needSession(id); // immer prüfen: der Cache allein berechtigt nicht zum Lesen
  if (views && views.id === id) return views.data;
  const gen = viewsGen;
  const c = await core();
  const data = JSON.parse(c.decrypt_vault(session, (await aget('vault', id)) || '{}'));
  await needSession(id); // währenddessen gesperrt?
  if (gen === viewsGen) views = { id, data };
  return data;
}

async function getView(id) {
  const v = (await getViews()).ciphers.find((x) => x.id === id);
  if (!v) throw new Error('Eintrag nicht gefunden');
  return v;
}

async function rawVault(id) {
  return JSON.parse((await aget('vault', id)) || '{"ciphers":[],"folders":[],"collections":[],"sends":[]}');
}

async function rawCipher(id, acc) {
  const c = (await rawVault(acc)).ciphers.find((x) => x.id === id);
  if (!c) throw new Error('Eintrag nicht gefunden');
  return c;
}

async function patchVault(fn, id) {
  id ??= await aid();
  await exclusive(async () => {
    if (!(await hasAccount(id))) return;
    const vault = await rawVault(id);
    fn(vault);
    vaultRev[id] = (vaultRev[id] || 0) + 1;
    await aset({ vault: JSON.stringify(vault) }, id);
  });
  dropViews();
  scheduleMenus();
}

function upsert(vault, cipher) {
  const i = vault.ciphers.findIndex((x) => x.id === cipher.id);
  if (i >= 0) vault.ciphers[i] = cipher;
  else vault.ciphers.push(cipher);
}

// Neue Einträge bekommen einen eigenen Schlüssel: dann kann ein Server keine Felder (z. B. URLs) zwischen
// Einträgen vertauschen. Server vor 2024.2.0 würden ihn verwerfen – im Zweifel ohne eigenen Schlüssel.
async function itemKeysSupported(id) {
  const known = await aget('itemKeys', id);
  if (known && Date.now() - known.ts < 86400000) return known.on;
  let cfg;
  try {
    cfg = (await api('/config', 'GET', undefined, id)) || {};
  } catch {
    return false;
  }
  const [y, m] = String(cfg.version || '').split('.').map(Number);
  const on = (y > 2024 || (y === 2024 && m >= 2)) && (cfg.featureStates || {})['cipher-key-encryption'] !== false;
  await aset({ itemKeys: { on, ts: Date.now() } }, id);
  return on;
}

// „Original“ für encrypt_cipher bei Neuanlage: enthält nur den frischen Eintragsschlüssel.
function freshKey(c, session, orgId) {
  const s = JSON.parse(session);
  const base = orgId ? s.orgs[orgId] : s.user;
  if (!base) throw new Error('Organisationsschlüssel fehlt');
  return { organizationId: orgId || null, key: c.key_encrypt(base, c.random_b64(64)) };
}

async function saveCipher(view) {
  const acc = await aid();
  const session = await needSession(acc);
  const c = await core();
  let orig = null;
  if (view.id) {
    orig = await rawCipher(view.id, acc);
    const old = await getView(view.id);
    if (view.type === 1 && old.login && old.login.password && old.login.password !== (view.login || {}).password) {
      const now = new Date().toISOString();
      view.passwordHistory = [
        { password: old.login.password, lastUsedDate: now },
        ...(old.passwordHistory || []),
      ].slice(0, 5);
      view.login.passwordRevisionDate = now;
    }
  } else if (await itemKeysSupported(acc)) orig = freshKey(c, session, view.organizationId);
  const encryptedFor = ((await aget('profile', acc)) || {}).id; // von aktuellen Servern verlangt
  const encrypt = (o) => ({ ...JSON.parse(c.encrypt_cipher(session, JSON.stringify(view), JSON.stringify(o))), encryptedFor });
  const req = encrypt(orig);
  let saved;
  if (view.id) saved = await api('/ciphers/' + view.id, 'PUT', req, acc);
  else if (view.organizationId) {
    if (!(view.collectionIds || []).length) throw new Error('Bitte mindestens eine Sammlung wählen');
    saved = await api('/ciphers/create', 'POST', { cipher: req, collectionIds: view.collectionIds }, acc);
  } else saved = await api('/ciphers', 'POST', req, acc);
  if (!view.id && req.key && !saved.key) {
    // Server hat den Schlüssel verworfen – der Eintrag wäre unlesbar: ohne eigenen Schlüssel neu ablegen.
    await aset({ itemKeys: { on: false, ts: Date.now() } }, acc);
    saved = await api('/ciphers/' + saved.id, 'PUT', encrypt({ organizationId: view.organizationId, revisionDate: saved.revisionDate }), acc);
  }
  await patchVault((v) => upsert(v, saved), acc);
  return { id: saved.id };
}

async function deleteCipher(id) {
  const acc = await aid();
  const v = await getView(id);
  if (v.deletedDate) {
    await api('/ciphers/' + id, 'DELETE', undefined, acc);
    await patchVault((vault) => {
      vault.ciphers = vault.ciphers.filter((x) => x.id !== id);
    }, acc);
  } else {
    await api('/ciphers/' + id + '/delete', 'PUT', undefined, acc);
    await patchVault((vault) => {
      const c = vault.ciphers.find((x) => x.id === id);
      if (c) c.deletedDate = new Date().toISOString();
    }, acc);
  }
  return {};
}

async function restoreCipher(id) {
  const acc = await aid();
  const saved = await api('/ciphers/' + id + '/restore', 'PUT', undefined, acc);
  await patchVault((v) => upsert(v, saved), acc);
  return {};
}

async function createFolder(name) {
  const acc = await aid();
  const c = await core();
  const f = await api('/folders', 'POST', { name: c.encrypt_text(await needSession(acc), name) }, acc);
  await patchVault((v) => v.folders.push(f), acc);
  return { id: f.id };
}
