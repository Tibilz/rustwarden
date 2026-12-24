// Passt eine Kopie von extension/ für Chrome an: Manifest, Service-Worker-Datei und Shim in den HTML-Seiten.
// Aufruf: node chrome/manifest.js <Zielordner>
const fs = require('fs');
const path = require('path');
const out = process.argv[2];
const file = (f) => path.join(out, f);
const m = JSON.parse(fs.readFileSync(file('manifest.json'), 'utf8'));

// Service Worker lädt dieselben Skripte wie die Safari-Hintergrundseite.
const scripts = ['compat.js', ...m.background.scripts].map((s) => `'${s}'`).join(', ');
fs.writeFileSync(file('sw.js'), `importScripts(${scripts});\n`);

m.background = { service_worker: 'sw.js' };
m.minimum_chrome_version = '127'; // action.openPopup ohne Nutzergeste
delete m.browser_specific_settings;
m.permissions = m.permissions.filter((p) => p !== 'nativeMessaging').concat('offscreen', 'idle');
for (const cs of m.content_scripts) cs.js = ['compat.js', ...cs.js];
for (const w of m.web_accessible_resources) {
  // passkey-page.js registriert der Service Worker selbst (syncPasskeyBridge) – für Seiten nicht abrufbar.
  w.resources = w.resources.filter((r) => r !== 'passkey-page.js').concat('compat.js');
}
fs.writeFileSync(file('manifest.json'), JSON.stringify(m, null, 2) + '\n');

// Erweiterungsseiten: den browser→chrome-Shim vor dem ersten eigenen Skript laden.
for (const f of fs.readdirSync(out).filter((x) => x.endsWith('.html') && x !== 'offscreen.html')) {
  const html = fs.readFileSync(file(f), 'utf8');
  if (!html.includes('<script src=')) throw new Error('kein Skript in ' + f);
  fs.writeFileSync(file(f), html.replace('<script src=', '<script src="compat.js"></script>\n    <script src='));
}
