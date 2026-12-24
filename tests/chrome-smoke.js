// Smoke-Test der Chrome-Variante in einem echten Chrome (Chrome for Testing; normales Chrome lädt
// entpackte Erweiterungen nicht mehr per Kommandozeile). Prüft Service Worker, WASM, PSL,
// Offscreen-Zwischenablage, Popup, Content-Script/Inline-Menü, Passkey-Brücke und Kontextmenüs.
// Aufruf: ./build-chrome.sh && npm i --no-save puppeteer-core && npx @puppeteer/browsers install chrome@stable
//         node tests/chrome-smoke.js <Pfad zur Chrome-for-Testing-Binärdatei>
// HEADLESS=1: ohne Fenster; KEEP_CLIPBOARD=1: das Leeren der Zwischenablage nicht prüfen.
const path = require('path');
const http = require('http');
const puppeteer = require('puppeteer-core');
const exe = process.argv[2];
const ext = path.resolve(__dirname, '../dist/chrome');
const server = http
  .createServer((q, r) => r.end('<!doctype html><meta charset="utf-8"><form><input id="u" name="username"><input id="p" type="password"><button>Login</button></form>'))
  .listen(0, '127.0.0.1');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let fails = 0;
const ok = (c, w) => { console.log((c ? 'OK   ' : 'FAIL ') + w); if (!c) fails++; };
(async () => {
  await new Promise((r) => server.listening ? r() : server.once('listening', r));
  const site = `http://127.0.0.1:${server.address().port}/`;
  const b = await puppeteer.launch({ executablePath: exe, headless: !!process.env.HEADLESS, pipe: true, enableExtensions: [ext],
    args: [...(process.env.CI ? ['--no-sandbox'] : []), '--no-first-run', '--window-size=900,700'] });
  const swT = await b.waitForTarget((t) => t.type() === 'service_worker' && t.url().endsWith('/sw.js'), { timeout: 15000 });
  const sw = await swT.worker();
  const id = new URL(swT.url()).host;
  ok(true, 'Service Worker startet (' + id + ')');
  const r = await sw.evaluate(async (keepClipboard) => {
    const out = {};
    out.platform = RW_PLATFORM + '/' + CHROME + '/' + NATIVE;
    const c = await core(); out.rand = c.random_b64(16).length;
    await loadPsl(); out.base = baseDomain('a.b.example.co.uk');
    out.st = await new Promise((res) => handlers.status({}, {}).then(res, (e) => res({ err: e.message })));
    out.gs = await handlers.getSettings({});
    try { if (!keepClipboard) await clearClipChrome(); out.clip = 'ok'; } catch (e) { out.clip = e.message; }
    await browser.storage.local.set({ settings: { ...(await settings()), inline: true } });
    return out;
  }, !!process.env.KEEP_CLIPBOARD);
  ok(r.platform === 'chrome/true/false', 'Plattform erkannt: ' + r.platform);
  ok(r.rand === 24, 'WASM-Kern läuft im Service Worker');
  ok(r.base === 'example.co.uk', 'Public-Suffix-Liste geladen: ' + r.base);
  ok(r.gs && r.gs.bioSupported === false, 'Touch ID als nicht verfügbar gemeldet');
  ok(r.clip === 'ok', 'Zwischenablage über Offscreen-Dokument geleert: ' + r.clip);
  // Popup
  const pop = await b.newPage();
  const errs = [];
  pop.on('pageerror', (e) => errs.push(e.message));
  pop.on('console', (m) => m.type() === 'error' && errs.push(m.text()));
  await pop.goto(`chrome-extension://${id}/popup.html`);
  await sleep(1500);
  const txt = await pop.evaluate(() => document.body.innerText);
  ok(/Master-Passwort|E-Mail/i.test(txt), 'Popup zeigt Anmeldung');
  ok(errs.length === 0, 'Popup ohne Fehler ' + errs.join(' | '));
  await pop.goto(`chrome-extension://${id}/popup.html#settings`); await sleep(800);
  // Content Script + Inline-Menü
  const pg = await b.newPage();
  const perr = [];
  pg.on('pageerror', (e) => perr.push(e.message));
  await pg.goto(site); await sleep(1000);
  await pg.click('#u'); await sleep(1500);
  const fr = pg.frames().find((f) => f.url().includes('inline.html'));
  ok(!!fr, 'Inline-Menü-iframe erscheint');
  if (fr) { const t = await fr.evaluate(() => document.body.innerText); ok(/RustWarden|Tresor|Login/.test(t), 'Inline-Menü antwortet: ' + t.trim().replace(/\n/g, ' ')); }
  const pk = await pg.evaluate(() => String(navigator.credentials.get).includes('native code'));
  ok(!pk, 'Passkey-Brücke in der Seite aktiv');
  ok(perr.length === 0, 'Seite ohne Fehler ' + perr.join(' | '));
  const menus = await sw.evaluate(async () => { await setupMenus(); return 'ok'; }).catch((e) => e.message);
  ok(menus === 'ok', 'Kontextmenüs anlegen: ' + menus);
  await b.close();
  server.close();
  console.log(fails ? fails + ' fehlgeschlagen' : 'alles OK');
  process.exit(fails ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
