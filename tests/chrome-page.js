// Browsertest mit entsperrtem Test-Tresor: Inline-Menü, Clickjacking-Abwehr, Speichern-Hinweis, Passkey-Brücke,
// Speicherzugriff des Content-Scripts. Der Server wird im Service Worker ersetzt.
// Aufruf wie tests/chrome-smoke.js (HEADLESS=1: ohne Fenster).
const path = require('path');
const http = require('http');
const puppeteer = require('puppeteer-core');
const ext = path.resolve(__dirname, '../dist/chrome');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let fails = 0;
const ok = (c, w) => { console.log((c ? 'OK   ' : 'FAIL ') + w); if (!c) fails++; };
const until = async (fn, ms = 6000) => {
  for (const end = Date.now() + ms; Date.now() < end; await sleep(100)) { const r = await fn(); if (r) return r; }
  return null;
};
const server = http.createServer((q, r) => {
  r.setHeader('Content-Type', 'text/html; charset=utf-8');
  r.end(q.url.startsWith('/danach')
    ? '<!doctype html><h1>Willkommen</h1>'
    : '<!doctype html><script>window.early = String(navigator.credentials.get)</script><form action="/danach" method="post"><input id="u" name="username"><br><input id="p" type="password"><button id="b">Login</button></form>');
});
(async () => {
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const site = `http://127.0.0.1:${server.address().port}/`;
  const b = await puppeteer.launch({ executablePath: process.argv[2], headless: !!process.env.HEADLESS, pipe: true, enableExtensions: [ext], args: [...(process.env.CI ? ['--no-sandbox'] : []), '--no-first-run', '--window-size=900,700'] });
  const sw = await (await b.waitForTarget((t) => t.type() === 'service_worker' && t.url().endsWith('/sw.js'), { timeout: 15000 })).worker();
  await sleep(500);
  await sw.evaluate(async (site) => {
    const c = await core();
    const session = JSON.stringify({ user: c.random_b64(64), orgs: {} });
    const id = 'a@x|us';
    const item = { type: 1, name: 'Testlogin', login: { username: 'bob', password: 'GEHEIM', uris: [{ uri: site, match: null }] } };
    await L.set({
      active: id, accounts: [{ id, email: 'a@x', server: { region: 'us' } }], settings: { inline: true },
      [`a:${id}:account`]: { email: 'a@x', server: { region: 'us' }, kdf: {}, tokens: { access: 't', refresh: 'r', exp: Date.now() + 9e6 } },
      [`a:${id}:vault`]: JSON.stringify({ ciphers: [{ id: 'l1', ...JSON.parse(c.encrypt_cipher(session, JSON.stringify(item), 'null')) }], folders: [], collections: [], sends: [] }),
      [`a:${id}:lastSync`]: Date.now(),
    });
    activeId = id; // der Service Worker hat „kein Konto“ schon zwischengespeichert
    await S.set({ ['s:' + id]: session });
    globalThis.api = async (p, method, body) => { if (p === '/config') throw new Error('Test'); return { ...body, id: 'neu' }; };
  }, site);

  const open = async () => { const pg = await b.newPage(); await pg.goto(site); return pg; };
  const frameOf = (pg, name) => until(() => pg.frames().find((f) => f.url().includes(name)));
  const value = (pg) => pg.$eval('#p', (e) => e.value);
  const clickIn = async (pg, frame, selector) => {
    const el = await until(() => frame.$(selector).catch(() => null));
    if (!el) return false;
    await sleep(900); // Mindestanzeigedauer + Sichtbarkeitsprüfung
    const box = await el.boundingBox();
    await pg.mouse.click(box.x + box.width / 2, box.y + box.height / 2);
    await sleep(700);
    return true;
  };

  // Passkey-Brücke vor dem ersten Skript der Seite
  let pg = await open();
  ok(!(await pg.evaluate(() => window.early)).includes('native code'), 'Passkey-Brücke ist vor den Skripten der Seite aktiv');

  // Content-Script kommt nicht an storage.local (Zugangstoken)
  const cdp = await pg.createCDPSession();
  const worlds = [];
  cdp.on('Runtime.executionContextCreated', (e) => worlds.push(e.context));
  await cdp.send('Runtime.enable');
  const world = worlds.find((w) => w.origin.startsWith('chrome-extension://'));
  const got = await cdp.send('Runtime.evaluate', { contextId: world && world.id, awaitPromise: true, returnByValue: true, expression: "chrome.storage.local.get(null).then((x) => 'LESBAR ' + Object.keys(x), (e) => 'gesperrt')" });
  ok(got.result.value === 'gesperrt', 'Content-Script kann den Speicher nicht lesen: ' + got.result.value);

  // Inline-Menü: normaler Klick füllt aus
  await pg.click('#u');
  let fr = await frameOf(pg, 'inline.html');
  ok(!!fr, 'Inline-Menü erscheint');
  const seen = await pg.evaluate(() => ({ iframes: document.querySelectorAll('iframe').length, frames: window.length, shadow: [...document.querySelectorAll('*')].some((e) => e.shadowRoot), urls: performance.getEntriesByType('resource').some((e) => /inline\.html#/.test(e.name)) }));
  ok(!seen.iframes && !seen.frames && !seen.shadow && !seen.urls, 'Seite sieht weder iframe noch Token: ' + JSON.stringify(seen));
  ok(/Testlogin/.test((await until(() => fr.evaluate(() => document.body.innerText))) || ''), 'Menü zeigt den passenden Login');
  await clickIn(pg, fr, '.row');
  ok((await value(pg)) === 'GEHEIM', 'Klick im Menü füllt aus');
  ok(!pg.frames().some((f) => f.url().includes('inline.html')), 'Menü schließt nach dem Ausfüllen');
  await pg.close();

  // Clickjacking: Menü unsichtbar machen bzw. verdecken → Klick darf nichts ausfüllen
  const attacks = {
    'durchsichtig': (h) => h.style.setProperty('opacity', '0.01', 'important'),
    'per clip-path beschnitten': (h) => h.style.setProperty('clip-path', 'inset(0 0 99% 0)', 'important'),
    'überdeckt (Klicks gehen durch)': () => {
      const d = document.createElement('div');
      d.popover = 'manual';
      d.style.cssText = 'position:fixed;inset:0;width:100vw;height:100vh;margin:0;background:#fff;pointer-events:none';
      d.textContent = 'Gewinnspiel';
      document.body.append(d);
      d.showPopover();
    },
  };
  for (const [name, fn] of Object.entries(attacks)) {
    pg = await open();
    await pg.click('#u');
    fr = await frameOf(pg, 'inline.html');
    if (fr) await until(() => fr.$('.row').catch(() => null));
    await pg.evaluate(`(${fn})([...document.documentElement.children].find((e) => e.popover === 'manual' && e.tagName === 'DIV'))`);
    const clicked = fr && (await clickIn(pg, fr, '.row'));
    ok(clicked && (await value(pg)) === '', 'Angriff abgewehrt: Menü ' + name);
    await pg.close();
  }

  // Speichern-Hinweis nach dem Absenden auf der Folgeseite
  pg = await open();
  await pg.type('#u', 'neu@example.com');
  await pg.type('#p', 'Neues-Passwort-1');
  await Promise.all([pg.waitForNavigation(), pg.keyboard.press('Enter')]);
  fr = await frameOf(pg, 'save.html');
  ok(!!fr, 'Speichern-Hinweis erscheint auf der Folgeseite');
  if (fr) {
    await until(() => fr.$('button.primary').catch(() => null));
    const text = await fr.evaluate(() => document.body.innerText);
    ok(/127\.0\.0\.1/.test(text) && /neu@example\.com/.test(text) && !/Neues-Passwort/.test(text), 'Hinweis nennt Seite und Benutzer, nicht das Passwort');
    if (process.env.SHOT) await pg.screenshot({ path: process.env.SHOT });
    await clickIn(pg, fr, 'button.primary');
    const saved = await sw.evaluate(async () => (await getViews()).ciphers.map((v) => v.login.password));
    ok(saved.includes('Neues-Passwort-1'), 'Klick auf „Speichern“ legt den Login an');
    ok(!!(await until(() => !pg.frames().some((f) => f.url().includes('save.html')), 4000)), 'Hinweis schließt danach');
  }
  await pg.close();

  // Passkey anlegen: Dialog in der Seite, Klick auf „Speichern“
  pg = await open();
  await pg.evaluate(() => {
    const id = new Uint8Array(8);
    window.made = navigator.credentials
      .create({ publicKey: { rp: { name: 'Test' }, user: { id, name: 'bob', displayName: 'Bob' }, challenge: new Uint8Array(32), pubKeyCredParams: [{ type: 'public-key', alg: -7 }] } })
      .then((c) => c.type + ':' + c.rawId.byteLength, (e) => e.name);
  });
  fr = await frameOf(pg, 'passkey.html');
  ok(fr && (await clickIn(pg, fr, 'button.primary')) && (await Promise.race([pg.evaluate(() => window.made), sleep(4000)])) === 'public-key:16', 'Passkey über den Dialog angelegt');
  await pg.close();

  // Popup-Ansichten
  pg = await b.newPage();
  await pg.setViewport({ width: 380, height: 640 });
  const perr = [];
  pg.on('pageerror', (e) => perr.push(e.message));
  await pg.goto(sw.url().replace('sw.js', 'popup.html'));
  await until(() => pg.$('.chips'));
  await pg.evaluate(() => viewHealth());
  ok(/Schwach \(1\)/i.test(await pg.evaluate(() => document.body.innerText)), 'Passwort-Check im Popup');
  if (process.env.SHOT) await pg.screenshot({ path: process.env.SHOT.replace('.png', '-health.png') });
  await pg.evaluate(() => viewSettings());
  ok(/Bildschirmsperre/.test(await pg.evaluate(() => document.body.innerText)) && !perr.length, 'Einstellungen ohne Fehler ' + perr.join(' | '));
  if (process.env.SHOT) await pg.screenshot({ path: process.env.SHOT.replace('.png', '-settings.png'), fullPage: true });
  await pg.close();

  // Passkeys abgeschaltet → Seite bleibt unberührt
  await sw.evaluate(() => handlers.setSettings({ settings: { passkeys: false } }));
  pg = await open();
  ok((await pg.evaluate(() => window.early)).includes('native code'), 'Passkeys aus: keine Brücke in der Seite');

  await b.close();
  server.close();
  console.log(fails ? fails + ' fehlgeschlagen' : 'alles OK');
  process.exit(fails ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
