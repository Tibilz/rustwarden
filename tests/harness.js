// Gemeinsame Umgebung für Offline-Tests: Hintergrundseite in einer Node-VM mit zwei Konten.
const fs = require('fs');
const vm = require('vm');
const path = require('path');
const nc = require('crypto');

const { DIR, read, background: SCRIPTS } = require('./sources');
const EXT = 'ext://rwid/';
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const store = () => {
  const d = {};
  return {
    d,
    get: async (k) => (k == null ? { ...d } : typeof k === 'string' ? { [k]: d[k] } : Object.fromEntries(k.map((x) => [x, d[x]]))),
    set: async (o) => void Object.assign(d, JSON.parse(JSON.stringify(o))),
    remove: async (k) => void [].concat(k).forEach((x) => delete d[x]),
  };
};
const ev = () => ({ fns: [], addListener(f) { this.fns.push(f); } });

// Frische Hintergrundseite mit zwei Konten A und B; `net(url, init)` spielt den Server.
const A = 'a@x|us';
const B = 'b@x|us';
async function background(net, extra = {}) {
  const browser = {
    storage: { local: store(), session: store() },
    runtime: { id: 'rwid', getURL: (p) => EXT + p, onMessage: ev(), onInstalled: ev(), onStartup: ev(), sendMessage: async () => ({}) },
    alarms: { create() {}, clear: async () => {}, onAlarm: ev() },
    action: { setBadgeText() {} },
    commands: { onCommand: ev() },
    tabs: { get: async (id) => ({ id, status: 'complete', url: 'https://x.example/' }), sendMessage: async () => ({ ok: true }) },
    ...extra,
  };
  const ctx = vm.createContext({
    browser, console, URL, URLSearchParams, TextEncoder, TextDecoder, WebAssembly, structuredClone, FormData, Blob,
    crypto: nc.webcrypto, atob, btoa, setTimeout, clearTimeout,
    fetch: async (u, init) => {
      if (/^https:/.test(String(u))) return net(String(u), init || {});
      const f = path.join(DIR, String(u).slice(EXT.length));
      return { arrayBuffer: async () => new Uint8Array(fs.readFileSync(f)), text: async () => fs.readFileSync(f, 'utf8') };
    },
  });
  for (const f of SCRIPTS) vm.runInContext(read(f), ctx, { filename: f });
  const run = (c) => vm.runInContext(c, ctx);
  const w = await run('core()');
  const session = JSON.stringify({ user: w.random_b64(64), orgs: {} });
  const L = browser.storage.local;
  const S = browser.storage.session;
  const server = { region: 'us' };
  const init = { active: A, accounts: [] };
  for (const [id, email] of [[A, 'a@x'], [B, 'b@x']]) {
    init.accounts.push({ id, email, server });
    init[`a:${id}:account`] = { email, server, kdf: {}, tokens: { access: 'tok-' + email, refresh: 'ref-' + email, exp: Date.now() + 9e6 } };
    init[`a:${id}:profile`] = { id: email, key: 'KEY-' + email };
    init[`a:${id}:vault`] = JSON.stringify({ ciphers: [], folders: [], collections: [], sends: [] });
  }
  await L.set(init);
  await S.set({ ['s:' + A]: session });
  const enc = (id, view) => ({ id, ...JSON.parse(w.encrypt_cipher(session, JSON.stringify(view), 'null')) });
  const vault = (id = A) => JSON.parse(L.d[`a:${id}:vault`]);
  // Nachricht wie vom Browser zugestellt (Standard: Popup)
  const send = (m, sender = { id: 'rwid', url: EXT + 'popup.html' }) =>
    new Promise((res) => browser.runtime.onMessage.fns[0](m, sender, res) === true || res(undefined));
  const setItems = (items, id = A) =>
    L.set({ [`a:${id}:vault`]: JSON.stringify({ ciphers: items.map(([i, v]) => enc(i, v)), folders: [], collections: [], sends: [] }) });
  return { run, w, L, S, session, enc, vault, send, setItems, browser, ctx };
}
const json = (o, status = 200) => new Response(JSON.stringify(o), { status });
const login = (name, password, uri) => ({ type: 1, name, login: { username: 'u', password, uris: [{ uri, match: null }] } });


// Führt benannte Tests aus; `eq` vergleicht per JSON.
async function runTests(title, make) {
  let n = 0;
  let fails = 0;
  const eq = (a, b, what) => {
    n++;
    if (JSON.stringify(a) === JSON.stringify(b)) return;
    fails++;
    console.error(`FEHLGESCHLAGEN: ${what}\n  erwartet ${JSON.stringify(b)}\n  erhalten ${JSON.stringify(a)}`);
  };
  for (const [name, fn] of Object.entries(make(eq))) {
    try {
      await fn();
    } catch (e) {
      fails++;
      console.error(`FEHLGESCHLAGEN: ${name}: ${e.stack}`);
    }
  }
  console.log(`${title}: ${n} Prüfungen, ${fails} fehlgeschlagen`);
  process.exit(fails ? 1 : 0);
}

module.exports = { background, runTests, json, login, wait, read, A, B, EXT };
