// Erzeugt das Chrome-Manifest aus extension/manifest.json.  Aufruf: node chrome/manifest.js <src> <dst>
const fs = require('fs');
const [src, dst] = process.argv.slice(2);
const m = JSON.parse(fs.readFileSync(src, 'utf8'));
m.background = { service_worker: 'sw.js' };
m.minimum_chrome_version = '127'; // action.openPopup ohne Nutzergeste
delete m.browser_specific_settings;
m.permissions = m.permissions.filter((p) => p !== 'nativeMessaging').concat('offscreen');
for (const cs of m.content_scripts) cs.js = ['compat.js', ...cs.js];
for (const w of m.web_accessible_resources) w.resources.push('compat.js');
fs.writeFileSync(dst, JSON.stringify(m, null, 2) + '\n');
