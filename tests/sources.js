// Dateilisten für die Tests – aus Manifest und popup.html, damit sie nie von der Erweiterung abweichen.
const fs = require('fs');
const path = require('path');
const DIR = path.join(__dirname, '../extension');
const read = (f, dir = DIR) => fs.readFileSync(path.join(dir, f), 'utf8');
const background = JSON.parse(read('manifest.json')).background.scripts;
const popup = [...read('popup.html').matchAll(/<script src="([^"]+)"/g)].map((m) => m[1]);
module.exports = { DIR, read, background, popup };
