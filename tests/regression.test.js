// Regressionstests ohne Server: Kontowechsel/Speichern während eines Syncs, Sperren während des
// Entschlüsselns, eigene Schlüssel pro Eintrag, Passwort-ändern-Formulare, Auswahllisten.
// Aufruf: node tests/regression.test.js   (braucht extension/wasm aus ./build.sh)
const fs = require('fs');
const vm = require('vm');
const path = require('path');
const nc = require('crypto');

const DIR = path.join(__dirname, '../extension');
const EXT = 'ext://rwid/';
const read = (f) => fs.readFileSync(path.join(DIR, f), 'utf8');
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
const ev = () => ({ addListener() {} });

// Frische Hintergrundseite mit zwei Konten A und B; `net(url, init)` spielt den Server.
const A = 'a@x|us';
const B = 'b@x|us';
async function background(net) {
  const browser = {
    storage: { local: store(), session: store() },
    runtime: { id: 'rwid', getURL: (p) => EXT + p, onMessage: ev(), onInstalled: ev(), onStartup: ev(), sendMessage: async () => ({}) },
    alarms: { create() {}, clear: async () => {}, onAlarm: ev() },
    action: { setBadgeText() {} },
    commands: { onCommand: ev() },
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
  for (const f of ['wasm/rw_core.js', 'background.js']) vm.runInContext(read(f), ctx, { filename: f });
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
  return { run, w, L, S, session, enc, vault };
}
const json = (o, status = 200) => new Response(JSON.stringify(o), { status });
const login = (name, password, uri) => ({ type: 1, name, login: { username: 'u', password, uris: [{ uri, match: null }] } });

let n = 0;
let fails = 0;
const eq = (a, b, what) => {
  n++;
  if (JSON.stringify(a) === JSON.stringify(b)) return;
  fails++;
  console.error(`FEHLGESCHLAGEN: ${what}\n  erwartet ${JSON.stringify(b)}\n  erhalten ${JSON.stringify(a)}`);
};

const tests = {
  async 'Kontowechsel während eines Syncs'() {
    const t = await background(async (u, i) => {
      await wait(60);
      return json({ profile: { id: 'neu', key: i.headers.Authorization }, ciphers: [{ id: 'von-a' }] });
    });
    const p = t.run('sync()');
    await wait(10);
    await t.run(`switchTo('${B}')`);
    await p;
    eq(t.L.d[`a:${B}:profile`].key, 'KEY-b@x', 'Profil von B bleibt unverändert');
    eq(t.vault(B).ciphers, [], 'Tresor von B bleibt unverändert');
    eq(t.L.d[`a:${A}:profile`].key, 'Bearer tok-a@x', 'Sync-Ergebnis landet bei A');
  },

  async 'Kontowechsel während der Token-Erneuerung'() {
    const t = await background(async (u) => {
      await wait(60);
      return u.includes('/connect/token') ? json({ access_token: 'neu-a', expires_in: 3600 }) : json({ profile: {}, ciphers: [] });
    });
    const acc = t.L.d[`a:${A}:account`];
    acc.tokens.exp = 0;
    const p = t.run('sync()');
    await wait(10);
    await t.run(`switchTo('${B}')`);
    await p;
    eq(t.L.d[`a:${B}:account`].tokens.access, 'tok-b@x', 'Token von B bleibt');
    eq(t.L.d[`a:${A}:account`].tokens.access, 'neu-a', 'neues Token landet bei A');
  },

  async 'Abgelaufene Sitzung meldet nur das betroffene Konto ab'() {
    const t = await background(async () => (await wait(60), json({ error: 'invalid_grant' }, 400)));
    t.L.d[`a:${A}:account`].tokens.exp = 0;
    const p = t.run('sync()').catch((e) => e.message);
    await wait(10);
    await t.run(`switchTo('${B}')`);
    await p;
    eq(t.L.d.accounts.map((a) => a.id), [B], 'nur A wird abgemeldet');
    eq(t.L.d.active, B, 'B bleibt aktiv');
  },

  async 'Abmelden während eines Syncs'() {
    const t = await background(async () => (await wait(60), json({ profile: {}, ciphers: [] })));
    const p = t.run('sync()').catch(() => {});
    await wait(10);
    await t.run('logout()');
    await p;
    eq(Object.keys(t.L.d).filter((k) => k.startsWith(`a:${A}:`) || k.startsWith('a::')), [], 'keine Reste des abgemeldeten Kontos');
  },

  async 'Speichern während eines Syncs'() {
    let calls = 0;
    // Erster Abruf: Stand vor dem Speichern; ab dem zweiten kennt der Server den neuen Eintrag.
    const t = await background(async () => {
      const ciphers = calls++ ? [{ id: 'neu' }] : [];
      await wait(60);
      return json({ profile: {}, ciphers });
    });
    const p = t.run('sync()');
    await wait(10);
    await t.run("patchVault((v) => v.ciphers.push({ id: 'neu' }))");
    await p;
    eq(t.vault().ciphers.map((c) => c.id), ['neu'], 'neuer Eintrag bleibt erhalten');
  },

  async 'Gleichzeitige Änderungen am Tresor'() {
    const t = await background(async () => json({}));
    await Promise.all(['1', '2', '3'].map((id) => t.run(`patchVault((v) => v.ciphers.push({ id: '${id}' }))`)));
    eq(t.vault().ciphers.length, 3, 'keine Änderung geht verloren');
  },

  async 'Sperren während des Entschlüsselns'() {
    const t = await background(async () => json({}));
    await t.L.set({ [`a:${A}:vault`]: JSON.stringify({ ciphers: [t.enc('l1', login('Bank', 'GEHEIM', 'https://bank.example'))], folders: [] }) });
    const readable = [];
    for (let k = 0; k < 15; k++) {
      await t.S.set({ ['s:' + A]: t.session });
      t.run('scheduleMenus = () => {}');
      const g = t.run('getViews()').catch(() => {});
      for (let i = 0; i < k; i++) await Promise.resolve();
      await t.run('lock()');
      await g;
      if (await t.run("getView('l1')").then(() => true, () => false)) readable.push(k);
      if (t.run('views') !== null) readable.push('Cache ' + k);
    }
    eq(readable, [], 'nach dem Sperren ist nichts mehr lesbar');
  },

  async 'Neue Einträge erhalten einen eigenen Schlüssel'() {
    const sent = [];
    const t = await background(async (u, i) => {
      if (u.endsWith('/config')) return json({ version: '2026.6.0', featureStates: {} });
      sent.push(JSON.parse(i.body));
      return json({ ...sent.at(-1), id: 'c' + sent.length });
    });
    await t.run(`saveCipher(${JSON.stringify(login('Bank', 'GEHEIM', 'https://bank.example'))})`);
    await t.run(`saveCipher(${JSON.stringify(login('Evil', 'x', 'https://evil.example'))})`);
    const [a, b] = t.vault().ciphers;
    eq([/^2\./.test(a.key), /^2\./.test(b.key), a.key !== b.key], [true, true, true], 'jeder Eintrag hat einen eigenen Schlüssel');
    eq((await t.run("getView('c1')")).login.password, 'GEHEIM', 'Eintrag ist lesbar');
    const swapped = JSON.parse(t.w.decrypt_vault(t.session, JSON.stringify({ ciphers: [{ ...a, login: { ...a.login, uris: b.login.uris } }] })));
    eq([swapped.ciphers[0].login.uris[0].uri, swapped.ciphers[0].decryptError], [null, true], 'verschobene URL wird erkannt');
    await t.run("getView('c1').then((v) => saveCipher({ ...v, name: 'Neu' }))");
    eq(sent.at(-1).key, a.key, 'Bearbeiten behält den Schlüssel');
  },

  async 'Alte Server: keine eigenen Schlüssel'() {
    for (const [what, cfg] of [
      ['zu alte Version', () => json({ version: '2024.1.9' })],
      ['ausdrücklich aus', () => json({ version: '2026.6.0', featureStates: { 'cipher-key-encryption': false } })],
      ['keine Auskunft', () => json({}, 404)],
    ]) {
      const t = await background(async (u, i) => (u.endsWith('/config') ? cfg() : json({ ...JSON.parse(i.body), id: 'c1' })));
      await t.run(`saveCipher(${JSON.stringify(login('Bank', 'GEHEIM', 'https://bank.example'))})`);
      eq(t.vault().ciphers[0].key, null, what);
    }
  },

  async 'Server verwirft den Schlüssel'() {
    const t = await background(async (u, i) =>
      u.endsWith('/config') ? json({ version: '2026.6.0' }) : json({ ...JSON.parse(i.body), key: null, id: 'c1', revisionDate: '2026-01-01T00:00:00Z' }),
    );
    await t.run(`saveCipher(${JSON.stringify(login('Bank', 'GEHEIM', 'https://bank.example'))})`);
    eq((await t.run("getView('c1')")).login.password, 'GEHEIM', 'Eintrag bleibt trotzdem lesbar');
  },

  async 'Importierte Einträge erhalten eigene Schlüssel'() {
    let body;
    const t = await background(async (u, i) => {
      if (u.endsWith('/config')) return json({ version: '2026.6.0' });
      if (u.endsWith('/import')) body = JSON.parse(i.body);
      return json({ profile: {}, ciphers: [] });
    });
    await t.run(`importVault({ json: ${JSON.stringify(JSON.stringify({ items: [login('X', 'p', 'https://x.example')] }))} })`);
    eq(/^2\./.test(body.ciphers[0].key), true, 'Import mit eigenem Schlüssel');
  },

  async 'Passwort-ändern-Formulare'() {
    const submit = (fields) => {
      const on = {};
      const sent = [];
      const form = {};
      const els = fields.map(([type, value, autocomplete = '']) => ({ type, value, autocomplete, form, getAttribute: () => type }));
      form.querySelectorAll = (q) => (q.includes('password') ? els.filter((e) => e.type === 'password') : els);
      vm.runInContext(
        read('content.js').replace(/^\uFEFF/, ''),
        vm.createContext({
          browser: { runtime: { sendMessage: async (m) => void sent.push(m) }, storage: { local: { get: async () => ({ settings: { passkeys: false } }) } } },
          addEventListener: (t, f) => (on[t] ??= []).push(f), window: {}, document: form, location: { href: 'https://x.example/' },
        }),
      );
      on.submit[0]({ isTrusted: true, target: form });
      const m = sent[0] || {};
      return [m.username, m.password, m.oldPassword || ''];
    };
    const pw = (v, ac) => ['password', v, ac];
    eq(submit([['text', 'bob'], pw('p')]), ['bob', 'p', ''], 'normaler Login');
    eq(submit([pw('ALT'), pw('NEU'), pw('NEU')]), ['', 'NEU', 'ALT'], 'alt / neu / wiederholen');
    eq(submit([pw('NEU'), pw('NEU'), pw('ALT')]), ['', 'NEU', 'ALT'], 'neu / wiederholen / alt');
    eq(submit([['email', 'b@x'], pw('NEU'), pw('NEU')]), ['b@x', 'NEU', ''], 'Registrierung mit Wiederholung');
    eq(submit([pw('NEU', 'new-password'), pw('ALT', 'current-password')]), ['', 'NEU', 'ALT'], 'autocomplete hat Vorrang');
    eq(submit([pw('ALT'), pw('NEU')]), ['', 'NEU', 'ALT'], 'alt / neu ohne Wiederholung');
  },

  async 'Geändertes Passwort wird dem richtigen Login zugeordnet'() {
    const t = await background(async () => json({}));
    const ciphers = [t.enc('l1', login('Eins', 'P1', 'https://x.example')), t.enc('l2', login('Zwei', 'P2', 'https://x.example'))];
    await t.L.set({ [`a:${A}:vault`]: JSON.stringify({ ciphers, folders: [] }) });
    await t.run("onSubmitted({ username: '', password: 'NEU', oldPassword: 'P2' }, { url: 'https://x.example/konto' })");
    const p = await t.run('evalPending()');
    eq([p.kind, p.id], ['update', 'l2'], 'Zuordnung über das alte Passwort');
  },

  async 'Auswahllisten'() {
    const pick = (value, options) => {
      const sel = {
        tagName: 'SELECT', name: '', id: '', value: '', options: options.map(([v, text]) => ({ value: v, text })),
        getAttribute: (k) => (k === 'autocomplete' ? 'x' : null), getBoundingClientRect: () => ({ width: 9, height: 9 }), dispatchEvent() {},
      };
      const window = {};
      window.top = window;
      const ctx = vm.createContext({
        window, location: { origin: 'o' }, document: { querySelectorAll: () => [sel] }, getComputedStyle: () => ({ visibility: 'visible' }),
        Event: class {}, HTMLInputElement: class {}, HTMLTextAreaElement: class {},
      });
      const src = read('background.js');
      vm.runInContext(src.slice(src.indexOf('function fillPage(d)'), src.indexOf('// Zugangsdaten, die für https')), ctx);
      ctx.d = { origin: 'o', kind: 'rules', rules: [['x', '', value]] };
      vm.runInContext('fillPage(d)', ctx);
      return sel.value;
    };
    const land = [['AT', 'Austria'], ['IN', 'India'], ['ES', 'Spain'], ['CH', 'Switzerland']];
    eq(pick('Spain', land), 'ES', 'Spain wird nicht zu India');
    eq(pick('Österreich', land), '', 'unbekannter Name wählt nichts Falsches');
    eq(pick('at', land), 'AT', 'Ländercode');
    eq(pick('04', [['3', 'März'], ['4', 'April']]), '4', 'Monat ohne führende Null');
    eq(pick('4', [['03', 'März'], ['04', 'April']]), '04', 'Monat mit führender Null');
    eq(pick('2030', [['29', '29'], ['30', '30']]), '30', 'zweistelliges Jahr');
  },
};

(async () => {
  for (const [name, fn] of Object.entries(tests)) {
    try {
      await fn();
    } catch (e) {
      fails++;
      console.error(`FEHLGESCHLAGEN: ${name}: ${e.stack}`);
    }
  }
  console.log(`regression: ${n} Prüfungen, ${fails} fehlgeschlagen`);
  process.exit(fails ? 1 : 0);
})();
