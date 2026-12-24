// RustWarden – Popup. Reines DOM, kein Framework. Alle Nutzdaten werden per textContent gesetzt.
'use strict';

const app = document.getElementById('app');
const toastEl = document.getElementById('toast');

const TYPE = { 1: 'Login', 2: 'Notiz', 3: 'Karte', 4: 'Identität', 5: 'SSH-Schlüssel' };
const BADGE = { 1: 'LG', 2: 'NO', 3: 'KA', 4: 'ID', 5: 'SSH' };
const CARD = [
  ['cardholderName', 'Karteninhaber'],
  ['brand', 'Marke'],
  ['number', 'Nummer', true],
  ['expMonth', 'Ablaufmonat'],
  ['expYear', 'Ablaufjahr'],
  ['code', 'Prüfnummer', true],
];
const IDENT = [
  ['title', 'Anrede'],
  ['firstName', 'Vorname'],
  ['middleName', 'Zweiter Vorname'],
  ['lastName', 'Nachname'],
  ['username', 'Benutzername'],
  ['company', 'Firma'],
  ['email', 'E-Mail'],
  ['phone', 'Telefon'],
  ['ssn', 'Sozialversicherungsnummer', true],
  ['passportNumber', 'Reisepassnummer', true],
  ['licenseNumber', 'Führerscheinnummer', true],
  ['address1', 'Adresse 1'],
  ['address2', 'Adresse 2'],
  ['address3', 'Adresse 3'],
  ['city', 'Stadt'],
  ['state', 'Bundesland'],
  ['postalCode', 'PLZ'],
  ['country', 'Land'],
];
const SSH = [
  ['publicKey', 'Öffentlicher Schlüssel'],
  ['keyFingerprint', 'Fingerabdruck'],
  ['privateKey', 'Privater Schlüssel', true],
];
const MATCH = { '': 'Standard', 0: 'Basis-Domain', 1: 'Host', 2: 'Beginnt mit', 3: 'Exakt', 4: 'Regex', 5: 'Nie' };

let tab = null;
let data = null; // Antwort von "list"
let query = '';
let filter = 'all';
let folderFilter = '';
let timer = null;
const verified = new Set();
let bioPrompted = false; // Touch ID nur einmal pro Öffnen des Popups automatisch anfragen
let showOthers = false; // weitere passende Logins trotz gemerktem Login aufgeklappt

// Safari schließt das Popup, sobald ein Dateidialog aufgeht – Dateiaktionen laufen deshalb in einem Tab.
const inTab = location.hash.startsWith('#tab');
if (inTab) document.body.classList.add('tab');

function openTab(route) {
  browser.tabs.create({ url: browser.runtime.getURL('popup.html#tab/' + (route || '')) });
  window.close();
}

function download(name, content, type) {
  const url = URL.createObjectURL(new Blob([content], { type: type || 'application/octet-stream' }));
  const a = el('a', { href: url, download: name });
  document.body.append(a);
  a.click();
  setTimeout(() => (URL.revokeObjectURL(url), a.remove()), 30000);
}

function pickFile(accept) {
  return new Promise((resolve) => {
    const i = el('input', { type: 'file', accept });
    i.onchange = () => resolve(i.files[0] || null);
    i.click();
  });
}

async function fileB64(file) {
  const u = new Uint8Array(await file.arrayBuffer());
  let str = '';
  for (let i = 0; i < u.length; i += 0x8000) str += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000));
  return btoa(str);
}

function b64Bytes(b) {
  const str = atob(b);
  const u = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i++) u[i] = str.charCodeAt(i);
  return u;
}

async function sha256Hex(text) {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

// ---------- Basis ----------

// Einheitliche Strich-Icons (24er Raster) statt Unicode-Zeichen, die je nach Schrift winzig ausfallen.
const ICONS = {
  back: 'M15 18l-6-6 6-6',
  sync: 'M21 12a9 9 0 1 1-2.64-6.36L21 8M21 3v5h-5',
  plus: 'M12 5v14M5 12h14',
  dice: 'M5 3h14a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2zM8.5 8.5h.01M15.5 8.5h.01M12 12h.01M8.5 15.5h.01M15.5 15.5h.01',
  send: 'M22 2L11 13M22 2l-7 20-4-9-9-4 20-7z',
  gear: 'M4 21v-7M4 10V3M12 21v-9M12 8V3M20 21v-5M20 12V3M1 14h6M9 8h6M17 16h6',
  external: 'M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6M15 3h6v6M10 14L21 3',
  user: 'M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2M12 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8z',
  key: 'M21 2l-2 2m-7.6 7.6a5.5 5.5 0 1 1-7.78 7.78 5.5 5.5 0 0 1 7.78-7.78zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4',
  clock: 'M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zM12 6v6l4 2',
  chevron: 'M9 18l6-6-6-6',
  eye: 'M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8zM12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z',
  copy: 'M9 9h11a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2h-9a2 2 0 0 1-2-2V9zM5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1',
  download: 'M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M7 10l5 5 5-5M12 15V3',
  x: 'M18 6L6 18M6 6l12 12',
};
function icon(name) {
  const NS = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(NS, 'svg');
  for (const [k, v] of Object.entries({ viewBox: '0 0 24 24', width: 20, height: 20, fill: 'none', stroke: 'currentColor',
    'stroke-width': 2, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true' })) svg.setAttribute(k, v);
  const path = document.createElementNS(NS, 'path');
  path.setAttribute('d', ICONS[name]);
  svg.append(path);
  return svg;
}
const iconBtn = (name, title, onclick) => el('button', { class: 'icon', title, 'aria-label': title, onclick }, icon(name));

function applyTheme(theme) {
  if (theme === 'light' || theme === 'dark') document.documentElement.setAttribute('data-theme', theme);
  else document.documentElement.removeAttribute('data-theme');
}

function el(tag, props, ...kids) {
  const e = document.createElement(tag);
  let value;
  for (const [k, v] of Object.entries(props || {})) {
    if (k === 'class') e.className = v;
    else if (k === 'value') value = v;
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (v === true) e.setAttribute(k, '');
    else if (v !== false && v != null) e.setAttribute(k, v);
  }
  for (const c of kids.flat(Infinity)) if (c != null && c !== false) e.append(c);
  if (value != null) e.value = value;
  return e;
}

async function send(cmd, extra) {
  const r = await browser.runtime.sendMessage({ cmd, ...(extra || {}) });
  if (!r || !r.ok) {
    const e = new Error((r && r.error) || 'Keine Antwort vom Hintergrundprozess');
    e.code = r && r.code;
    throw e;
  }
  return r;
}

function toast(msg) {
  toastEl.textContent = msg;
  toastEl.classList.add('show');
  clearTimeout(toast.t);
  toast.t = setTimeout(() => toastEl.classList.remove('show'), 1800);
}

function render(...nodes) {
  clearInterval(timer);
  timer = null;
  // Wie in el(): bedingte Teile (`x && el(...)`) liefern null/false und dürfen nicht als Text erscheinen.
  app.replaceChildren(...nodes.flat(Infinity).filter((n) => n != null && n !== false));
}

// Safari verlangt Clipboard-Zugriff im Klick-Kontext – daher ClipboardItem mit Promise.
async function copy(value, label) {
  const p = Promise.resolve(value).then((v) => String(v ?? ''));
  // Für das optionale automatische Leeren der Zwischenablage (nur der Hash verlässt das Popup).
  p.then(sha256Hex)
    .then((hash) => send('copied', { hash }))
    .catch(() => {});
  try {
    if (window.ClipboardItem) {
      await navigator.clipboard.write([
        new ClipboardItem({ 'text/plain': p.then((t) => new Blob([t], { type: 'text/plain' })) }),
      ]);
    } else {
      await navigator.clipboard.writeText(await p);
    }
    toast(`${label} kopiert`);
  } catch {
    try {
      await navigator.clipboard.writeText(await p);
      toast(`${label} kopiert`);
    } catch {
      toast('Kopieren fehlgeschlagen');
    }
  }
}

function header(title, { back, actions } = {}) {
  return el(
    'header',
    {},
    back && iconBtn('back', 'Zurück', back),
    el('h1', {}, title),
    actions,
  );
}

function busy(btn, fn) {
  return async (e) => {
    if (e) e.preventDefault();
    const b = typeof btn === 'function' ? btn() : btn;
    if (b) b.disabled = true;
    try {
      await fn(e);
    } catch (err) {
      toast(err.message);
    } finally {
      if (b) b.disabled = false;
    }
  };
}

// Passwort-Dialog. `submit(wert)` darf mit Fehler ablehnen (Dialog bleibt offen); liefert sein Ergebnis oder null.
function askSecret({ text, label, button = 'Bestätigen', repeat, submit }) {
  return new Promise((resolve) => {
    const inp = el('input', { type: 'password', placeholder: label, autocomplete: 'off' });
    const again = repeat ? el('input', { type: 'password', placeholder: label + ' wiederholen', autocomplete: 'off', style: 'margin-top:6px' }) : null;
    const ok = el('button', { class: 'primary' }, button);
    const done = (r) => {
      dlg.remove();
      resolve(r);
    };
    const dlg = el(
      'div',
      { class: 'modal' },
      el(
        'form',
        {
          onsubmit: busy(ok, async () => {
            if (again && again.value !== inp.value) throw new Error('Die Passwörter stimmen nicht überein');
            done(await submit(inp.value));
          }),
        },
        el('p', {}, text),
        inp,
        again,
        el('div', { class: 'btns' }, el('button', { type: 'button', onclick: () => done(null) }, 'Abbrechen'), ok),
      ),
    );
    document.body.append(dlg);
    inp.focus();
  });
}

const askPassword = async () =>
  !!(await askSecret({ text: 'Master-Passwort erneut eingeben', label: 'Master-Passwort', submit: (password) => send('verify', { password }) }));

async function guard(it) {
  if (!it.reprompt || verified.has(it.id)) return true;
  if (!(await askPassword())) return false;
  verified.add(it.id);
  return true;
}
