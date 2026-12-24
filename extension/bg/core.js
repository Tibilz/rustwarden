// RustWarden – Background (nicht persistent). Hält keinen dauerhaften Zustand im Speicher:
// Schlüssel liegen in storage.session (nur RAM), der verschlüsselte Tresor in storage.local.
// Der WASM-Kern wird erst geladen, wenn tatsächlich Kryptografie gebraucht wird.
'use strict';

const CLIENT_VERSION = '2026.10.0';
// Chrome-Build: compat.js setzt RW_PLATFORM. Dort gibt es keine native App (kein Touch ID) und
// die Zwischenablage wird über ein Offscreen-Dokument geleert.
const CHROME = globalThis.RW_PLATFORM === 'chrome';
const NATIVE = !CHROME && typeof browser.runtime.sendNativeMessage === 'function';
const DEVICE = CHROME ? { type: '2', name: 'chrome' } : { type: '20', name: 'safari' };
const HEAD = {
  Accept: 'application/json',
  'Bitwarden-Client-Name': 'browser',
  'Bitwarden-Client-Version': CLIENT_VERSION,
  'Device-Type': DEVICE.type,
};
const DEFAULTS = {
  timeout: 15,
  timeoutAction: 'lock', // 'lock' | 'logout'
  clipClear: 0,
  addPrompt: true,
  updatePrompt: true,
  neverDomains: [],
  defaultMatch: 0, // 0 Basis-Domain, 1 Host, 2 Beginnt mit, 3 Exakt, 4 Regex, 5 Nie
  autoCopyTotp: true,
  badge: false,
  autoFill: false,
  saveBar: true, // „Speichern?“ direkt auf der Seite anbieten (sonst nur im Popup)
  lockOnIdle: true, // bei Bildschirmsperre/Ruhezustand sperren (nur Chrome, Safari kennt die API nicht)
  inline: false,
  passkeys: true,
  bioAutoPrompt: true, // beim Öffnen des gesperrten Popups sofort nach Touch ID fragen
  rememberHost: true, // zuletzt verwendeten Login pro Host merken
  quickCopy: true,
  showCards: false,
  showIdentities: true,
  theme: 'system', // 'system' | 'light' | 'dark'
  v: 2, // Version der Einstellungen (für einmalige Umstellungen)
};
const EXT = browser.runtime.getURL('');

const L = browser.storage.local;
// Sitzungsschlüssel nicht für Content-Scripts lesbar machen (Standard in Chrome; in Safari explizit setzen).
try {
  browser.storage.session?.setAccessLevel?.({ accessLevel: 'TRUSTED_CONTEXTS' })?.catch?.(() => {});
} catch {}
// Chrome: auch storage.local (Zugangstoken, verschlüsselter Tresor) vor Content-Scripts verschließen; sie
// fragen ihre drei Schalter per Nachricht ab. In Safari liest das Content-Script die Einstellungen selbst.
if (CHROME) L.setAccessLevel?.({ accessLevel: 'TRUSTED_CONTEXTS' })?.catch?.(() => {});
const mem = {};
const S = browser.storage.session || {
  get: async (k) => (k == null ? { ...mem } : Object.fromEntries([].concat(k).map((x) => [x, mem[x]]))),
  set: async (o) => void Object.assign(mem, o),
  remove: async (k) => void [].concat(k).forEach((x) => delete mem[x]),
  clear: async () => void Object.keys(mem).forEach((k) => delete mem[k]),
};
const lget = async (k) => (await L.get(k))[k];
const sget = async (k) => (await S.get(k))[k];

// Kontobezogene Daten liegen unter "a:<kontoId>:<name>", die Sitzung unter "s:<kontoId>".
let activeId;
async function aid() {
  if (activeId === undefined) activeId = (await lget('active')) || '';
  return activeId;
}
// `id`: Vorgänge mit Netzwerkzugriff merken sich ihr Konto zu Beginn und geben es überall mit – das aktive
// Konto kann währenddessen wechseln.
const aget = async (k, id) => lget(`a:${id ?? (await aid())}:${k}`);
async function aset(o, id) {
  id ??= await aid();
  const r = {};
  for (const k in o) r[`a:${id}:${k}`] = o[k];
  await L.set(r);
}
const adel = async (k) => L.remove(`a:${await aid()}:${k}`);
// `lockAt`: Ende der Sperrfrist. Timer können im Ruhezustand ausfallen oder verspätet kommen – die Frist
// gilt trotzdem ab der ersten Anfrage danach.
async function getSession(id) {
  id ??= await aid();
  if (!id) return undefined;
  const r = await S.get(['s:' + id, 'lockAt']);
  if (r['s:' + id] && r.lockAt && Date.now() >= r.lockAt) {
    await onTimeout();
    return undefined;
  }
  return r['s:' + id];
}
async function setSession(v, id) {
  await S.remove('lockAt');
  await S.set({ ['s:' + id]: v });
}
async function needSession(id) {
  const s = await getSession(id);
  if (!s) throw new Error('Tresor ist gesperrt');
  return s;
}
const accountList = async () => (await lget('accounts')) || [];
const hasAccount = async (id) => (await accountList()).some((a) => a.id === id);

// Lesen-Ändern-Schreiben an Kontodaten nacheinander ausführen, damit sich nichts gegenseitig überschreibt.
// Innerhalb von `fn` weder Netzwerkzugriffe noch ein weiteres exclusive().
let queue = Promise.resolve();
function exclusive(fn) {
  const p = queue.then(fn);
  queue = p.catch(() => {});
  return p;
}
const vaultRev = {}; // Konto → Zähler lokaler Tresor-Änderungen (erkennt Änderungen während eines Syncs)

let wasmReady = null;
let views = null; // Cache der entschlüsselten Einträge, solange die Page lebt
let viewsGen = 0;
function dropViews() {
  views = null;
  viewsGen++; // laufende Entschlüsselungen dürfen ihr Ergebnis nicht mehr ablegen
}

function core() {
  return (wasmReady ??= fetch(browser.runtime.getURL('wasm/rw_core_bg.wasm'))
    .then((r) => r.arrayBuffer())
    .then((buf) => wasm_bindgen({ module_or_path: buf }))
    .then(() => guardCore(wasm_bindgen)));
}

// Nach einem WebAssembly-Trap (z. B. Speicherüberlauf) ist der Zustand des Moduls unbestimmt:
// beim nächsten Aufruf frisch instanziieren statt die kaputte Instanz weiterzuverwenden.
function guardCore(w) {
  return new Proxy(w, {
    get(t, k) {
      const f = t[k];
      if (typeof f !== 'function') return f;
      return (...a) => {
        try {
          return f(...a);
        } catch (e) {
          if (e instanceof WebAssembly.RuntimeError) wasmReady = null;
          throw e;
        }
      };
    },
  });
}

// ---------- Helfer ----------

function camel(o) {
  if (Array.isArray(o)) return o.map(camel);
  if (o && typeof o === 'object') {
    const r = {};
    for (const k in o) r[k ? k[0].toLowerCase() + k.slice(1) : k] = camel(o[k]);
    return r;
  }
  return o;
}

function toB64(u8) {
  let s = '';
  for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000));
  return btoa(s);
}
function fromB64(b) {
  const s = atob(b);
  const u = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) u[i] = s.charCodeAt(i);
  return u;
}
const b64url = (b) => b.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

function serverBase(server) {
  const b = String(server.base || '').trim().replace(/\/+$/, '');
  let u;
  try {
    u = new URL(b);
  } catch {
    throw new Error('Ungültige Server-URL');
  }
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname);
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && local)) throw new Error('Server-URL muss mit https:// beginnen');
  if (u.username || u.password) throw new Error('Server-URL darf keine Zugangsdaten enthalten');
  return b;
}

function urls(server) {
  if (server.region === 'eu') return { id: 'https://identity.bitwarden.eu', api: 'https://api.bitwarden.eu' };
  if (server.region === 'self') return { id: serverBase(server) + '/identity', api: serverBase(server) + '/api' };
  return { id: 'https://identity.bitwarden.com', api: 'https://api.bitwarden.com' };
}

function errText(body, status) {
  if (body && typeof body === 'object') {
    const v = body.validationErrors && Object.values(body.validationErrors)[0];
    return (
      (body.errorModel && body.errorModel.message) ||
      (v && v[0]) ||
      body.message ||
      body.error_description ||
      (body.error && typeof body.error === 'object' ? body.error.description || body.error.reason : body.error) ||
      `HTTP ${status}`
    );
  }
  return `HTTP ${status}`;
}

const UNREACHABLE =
  'Server nicht erreichbar. Prüfe VPN, Website-Zugriff der Erweiterung für die Server-Adresse und ob das ' +
  '(selbst signierte) Zertifikat im Schlüsselbund als vertrauenswürdig markiert ist.';

async function http(url, init) {
  let res;
  try {
    res = await fetch(url, init);
  } catch {
    throw new Error(UNREACHABLE);
  }
  let body = null;
  const text = await res.text();
  if (text) {
    try {
      body = camel(JSON.parse(text));
    } catch {}
  }
  return { ok: res.ok, status: res.status, body };
}

async function deviceId() {
  let id = await lget('deviceId');
  if (!id) {
    id = crypto.randomUUID();
    await L.set({ deviceId: id });
  }
  return id;
}

async function settings() {
  const saved = (await lget('settings')) || {};
  const st = { ...DEFAULTS, ...saved, _set: saved };
  // Frühere Version hatte nur einen Schalter für beide Speicher-Angebote.
  if (st.savePrompt === false && !('addPrompt' in st._set)) st.addPrompt = st.updatePrompt = false;
  // v2: Identitäten werden (wie bei Bitwarden) standardmäßig im Popup angeboten – auch für alle,
  // die den alten Standard „aus“ gespeichert haben. Danach gilt die eigene Wahl.
  if (!(saved.v >= 2)) {
    st.showIdentities = true;
    st.v = 2;
  }
  delete st._set;
  delete st.savePrompt;
  return st;
}

async function native(msg) {
  if (!NATIVE) throw new Error('Touch ID ist in diesem Browser nicht verfügbar');
  let r;
  try {
    r = await browser.runtime.sendNativeMessage('application.id', msg);
  } catch (e) {
    throw new Error('Native Komponente nicht erreichbar: ' + ((e && e.message) || e));
  }
  if (!r || r.error) {
    const e = new Error((r && r.error) || 'Keine Antwort der nativen Komponente');
    e.code = r && r.cancelled ? 'cancelled' : undefined;
    throw e;
  }
  return r;
}
