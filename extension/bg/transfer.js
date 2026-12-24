'use strict';

// ---------- Export / Import (Bitwarden-JSON, auch passwortgeschützt; Import auch aus CSV) ----------

const EXPORT_KDF = { kdf: 0, kdfIterations: 600000 };

async function exportVault(m) {
  if (m.password !== undefined && String(m.password).length < 8) throw new Error('Das Export-Passwort braucht mindestens 8 Zeichen');
  const v = await getViews();
  const items = v.ciphers
    .filter((c) => !c.organizationId && !c.deletedDate && !c.decryptError)
    .map((c) => ({
      id: c.id,
      organizationId: null,
      folderId: c.folderId || null,
      type: c.type,
      reprompt: c.reprompt || 0,
      name: c.name,
      notes: c.notes || null,
      favorite: !!c.favorite,
      fields: c.fields || [],
      login: c.login
        ? { ...c.login, uris: (c.login.uris || []).map((u) => ({ match: u.match ?? null, uri: u.uri })) }
        : undefined,
      card: c.card || undefined,
      identity: c.identity || undefined,
      secureNote: c.secureNote || undefined,
      sshKey: c.sshKey || undefined,
      passwordHistory: c.passwordHistory || null,
      revisionDate: c.revisionDate,
      creationDate: c.creationDate,
      deletedDate: null,
      collectionIds: null,
    }));
  const json = JSON.stringify({ encrypted: false, folders: v.folders, items }, null, 2);
  return { json: m.password === undefined ? json : await protectExport(json, m.password), count: items.length };
}

// Passwortgeschütztes Bitwarden-Format: lässt sich auch in die offiziellen Apps importieren.
async function protectExport(json, password) {
  const c = await core();
  const salt = c.random_b64(16);
  const key = c.export_key(password, salt, JSON.stringify(EXPORT_KDF));
  return JSON.stringify(
    {
      encrypted: true,
      passwordProtected: true,
      salt,
      kdfType: EXPORT_KDF.kdf,
      kdfIterations: EXPORT_KDF.kdfIterations,
      encKeyValidation_DO_NOT_EDIT: c.text_encrypt(key, crypto.randomUUID()),
      data: c.text_encrypt(key, json),
    },
    null,
    2,
  );
}

async function unprotectExport(d, password) {
  const c = await core();
  const kdf = { kdf: d.kdfType, kdfIterations: d.kdfIterations, kdfMemory: d.kdfMemory, kdfParallelism: d.kdfParallelism };
  const key = c.export_key(String(password), String(d.salt), JSON.stringify(kdf));
  try {
    c.text_decrypt(key, d.encKeyValidation_DO_NOT_EDIT);
  } catch {
    throw new Error('Falsches Export-Passwort');
  }
  return JSON.parse(c.text_decrypt(key, d.data));
}

// Liest den Dateiinhalt (JSON, geschütztes JSON oder CSV) in die Struktur eines Bitwarden-JSON-Exports.
async function readImport(m) {
  const text = String(m.json || '').replace(/^\uFEFF/, '');
  if (!/^\s*[{[]/.test(text)) return parseCsvExport(text);
  let d;
  try {
    d = JSON.parse(text);
  } catch {
    throw new Error('Datei ist kein gültiges JSON');
  }
  if (d.encrypted && d.passwordProtected) {
    if (!m.password) {
      const e = new Error('Diese Datei ist mit einem Passwort geschützt');
      e.code = 'needPassword';
      throw e;
    }
    d = await unprotectExport(d, m.password);
  }
  if (d.encrypted) throw new Error('Kontogebundene verschlüsselte Exporte werden nicht unterstützt – bitte passwortgeschützt exportieren');
  if (!Array.isArray(d.items)) throw new Error('Kein Bitwarden-JSON-Export (items fehlt)');
  return d;
}

// CSV nach RFC 4180 (Anführungszeichen, Zeilenumbrüche in Feldern); Trennzeichen Komma oder Semikolon.
function parseCsv(text) {
  const head = text.split(/\r?\n/, 1)[0];
  const sep = head.split(';').length > head.split(',').length ? ';' : ',';
  const rows = [[]];
  let cur = '';
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quoted) {
      if (ch !== '"') cur += ch;
      else if (text[i + 1] === '"') (cur += '"'), i++;
      else quoted = false;
    } else if (ch === '"' && cur === '') quoted = true;
    else if (ch === sep) rows.at(-1).push(cur), (cur = '');
    else if (ch === '\n') rows.at(-1).push(cur.replace(/\r$/, '')), (cur = ''), rows.push([]);
    else cur += ch;
  }
  rows.at(-1).push(cur);
  return rows.filter((r) => r.some((x) => x.trim()));
}

// Spaltennamen der gängigen Exporte (Chrome/Edge, Safari, Firefox, Bitwarden, 1Password, LastPass, KeePassXC).
const CSV_COLUMNS = {
  name: ['name', 'title', 'titel', 'account'],
  url: ['url', 'login_uri', 'website', 'webseite', 'urls'],
  username: ['username', 'login_username', 'benutzername', 'user', 'email', 'e-mail'],
  password: ['password', 'login_password', 'passwort', 'kennwort'],
  notes: ['notes', 'note', 'extra', 'notizen', 'comments'],
  totp: ['totp', 'otpauth', 'login_totp', 'otp'],
  folder: ['folder', 'grouping', 'group', 'ordner'],
  favorite: ['favorite', 'fav'],
  reprompt: ['reprompt'],
  type: ['type'],
  fields: ['fields'],
};

function parseCsvExport(text) {
  const [head = [], ...rows] = parseCsv(text.replace(/^\uFEFF/, ''));
  const names = head.map((h) => h.trim().toLowerCase());
  const col = {};
  for (const k in CSV_COLUMNS) col[k] = CSV_COLUMNS[k].map((n) => names.indexOf(n)).find((i) => i >= 0) ?? -1;
  if (col.password < 0) throw new Error('CSV nicht erkannt: Es fehlt eine Spalte für das Passwort');
  const folders = [];
  const items = rows.map((row) => {
    const get = (k) => (col[k] >= 0 && row[col[k]]) || null;
    const url = get('url');
    // Bitwarden schreibt mehrere Adressen durch Komma getrennt in ein Feld.
    const uris = !url ? [] : names[col.url] === 'login_uri' ? url.split(/,(?=[a-z][a-z0-9+.-]*:\/\/)/i) : [url];
    const host = url && parseUrl(url);
    const it = {
      type: get('type') === 'note' || url === 'http://sn' ? 2 : 1, // http://sn: Notiz bei LastPass
      name: get('name') || (host && host.hostname) || null,
      notes: get('notes'),
      favorite: get('favorite') === '1',
      reprompt: get('reprompt') === '1' ? 1 : 0,
      folderId: null,
    };
    const folder = get('folder');
    if (folder) {
      let f = folders.find((x) => x.name === folder);
      if (!f) folders.push((f = { id: 'csv-' + folders.length, name: folder }));
      it.folderId = f.id;
    }
    if (get('fields')) {
      it.fields = get('fields').split('\n').map((l) => {
        const i = l.indexOf(': ');
        return { type: 0, name: i < 0 ? l : l.slice(0, i), value: i < 0 ? null : l.slice(i + 2) };
      });
    }
    if (it.type === 2) it.secureNote = { type: 0 };
    else it.login = { username: get('username'), password: get('password'), totp: get('totp'), uris: uris.map((uri) => ({ uri, match: null })) };
    return it;
  });
  return { encrypted: false, folders, items };
}

async function importVault(m) {
  const acc = await aid();
  const d = await readImport(m);
  const c = await core();
  const session = await needSession(acc);
  const folders = Array.isArray(d.folders) ? d.folders.filter((f) => f && f.name) : [];
  const folderIndex = new Map(folders.map((f, i) => [f.id, i]));
  const ciphers = [];
  const folderRelationships = [];
  const userId = ((await aget('profile', acc)) || {}).id;
  const ownKeys = await itemKeysSupported(acc);
  for (const it of d.items) {
    if (!it || ![1, 2, 3, 4, 5].includes(it.type)) continue;
    const view = { ...it, id: undefined, organizationId: null, folderId: null, collectionIds: null, name: it.name || '(ohne Namen)' };
    if (view.login && Array.isArray(view.login.fido2Credentials)) {
      view.login = { ...view.login, newFido2Credentials: view.login.fido2Credentials }; // Passkeys mit importieren
    }
    ciphers.push({ ...JSON.parse(c.encrypt_cipher(session, JSON.stringify(view), JSON.stringify(ownKeys ? freshKey(c, session) : null))), encryptedFor: userId });
    if (folderIndex.has(it.folderId)) folderRelationships.push({ key: ciphers.length - 1, value: folderIndex.get(it.folderId) });
  }
  if (!ciphers.length) throw new Error('Keine importierbaren Einträge gefunden');
  await api('/ciphers/import', 'POST', {
    ciphers,
    folders: folders.map((f) => ({ name: c.encrypt_text(session, f.name) })),
    folderRelationships,
  }, acc);
  await sync(acc);
  return { count: ciphers.length };
}
