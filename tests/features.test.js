// Offline-Tests: Passwort-Check, Export/Import, Speichern-Hinweis, Fenster-Prüfung, Sperren.
// Aufruf: node tests/features.test.js   (braucht extension/wasm aus ./build.sh)
const nc = require('crypto');
const { background, runTests, json, login, wait, A, EXT } = require('./harness');

const TAB = { id: 3, url: 'https://x.example/login' };
const WEB = { id: 'rwid', url: TAB.url, frameId: 0, tab: TAB };
const frame = (page, frameId = 5) => ({ id: 'rwid', url: EXT + page, frameId, tab: TAB });
const none = async () => json({}, 404);

runTests('features', (eq) => ({
  async 'Passwort-Check: schwach und mehrfach verwendet'() {
    const t = await background(none);
    const strong = 'vK8#qLz!92mWfTx$';
    await t.setItems([
      ['a', login('A', 'passwort123', 'https://a.example')],
      ['b', login('B', strong, 'https://b.example')],
      ['c', login('C', strong, 'https://c.example')],
      ['d', login('D', 'korrekt-pferd-batterie-klammer', 'https://d.example')],
      ['e', { type: 2, name: 'Notiz', notes: 'x' }],
    ]);
    const r = await t.send({ cmd: 'health' });
    eq([r.checked, r.weak, r.reused], [4, ['a'], [['b', 'c']]], 'Ergebnis');
    eq(JSON.stringify(r).includes(strong), false, 'Antwort enthält keine Passwörter');
    for (const pw of ['aaaaaaaaaaaaaaaaaaaa', '1234567890123456', 'Qwertz2024!', 'abcdefghijklmnop', 'P@ssw0rd!!', 'Sommer2024'])
      eq(t.run(`weakPassword(${JSON.stringify(pw)})`), true, 'schwach: ' + pw);
    for (const pw of ['fT7$kq9Zp2xL', 'mzkqhwtrpvnxgy', '9f8a3c1e7b2d4f60'])
      eq(t.run(`weakPassword(${JSON.stringify(pw)})`), false, 'stark: ' + pw);
  },

  async 'Datenlecks: nur fünf Zeichen des Hashs verlassen den Rechner'() {
    const seen = [];
    const sha = (s) => nc.createHash('sha1').update(s).digest('hex').toUpperCase();
    const t = await background(async (u, i) => {
      seen.push([u, i]);
      return new Response([`${sha('passwort123').slice(5)}:4711`, `${'0'.repeat(35)}:0`].join('\r\n'));
    });
    await t.setItems([['a', login('A', 'passwort123', 'https://a.example')], ['b', login('B', 'passwort123', 'https://b.example')], ['c', login('C', 'sauber', 'https://c.example')]]);
    const r = await t.send({ cmd: 'healthLeaks' });
    eq(r.leaked, { a: 4711, b: 4711 }, 'Treffer');
    eq(seen.map((x) => x[0]).sort(), ['passwort123', 'sauber'].map((p) => 'https://api.pwnedpasswords.com/range/' + sha(p).slice(0, 5)).sort(), 'nur Präfixe, je Passwort eine Anfrage');
    eq(seen.every(([, i]) => i.headers['Add-Padding'] === 'true' && !i.headers.Authorization && i.credentials === 'omit'), true, 'ohne Anmeldedaten');
    const bad = await background(async () => json({}, 503));
    await bad.setItems([['a', login('A', 'x', 'https://a.example')]]);
    eq((await bad.send({ cmd: 'healthLeaks' })).ok, false, 'Dienst nicht erreichbar ist ein Fehler, kein „sauber“');
  },

  async 'Verschlüsselter Export im Bitwarden-Format'() {
    let posted;
    const t = await background(async (u, i) => {
      if (u.endsWith('/import')) posted = JSON.parse(i.body);
      return u.endsWith('/config') ? json({}, 404) : json({ profile: {}, ciphers: [] });
    });
    await t.setItems([['a', login('Bank', 'GEHEIM', 'https://a.example')]]);
    eq((await t.send({ cmd: 'export', password: 'kurz' })).ok, false, 'zu kurzes Export-Passwort');
    const x = await t.send({ cmd: 'export', password: 'Export Passwort' });
    const d = JSON.parse(x.json);
    eq([d.encrypted, d.passwordProtected, d.kdfType, d.kdfIterations, /GEHEIM|Bank/.test(x.json)], [true, true, 0, 600000, false], 'Kopf');
    // Unabhängig nach dem Bitwarden-Verfahren entschlüsseln: PBKDF2 mit dem Salt als Text, dann HKDF-Expand.
    const mk = nc.pbkdf2Sync('Export Passwort', d.salt, d.kdfIterations, 32, 'sha256');
    const ex = (info) => nc.createHmac('sha256', mk).update(info).update(Buffer.from([1])).digest();
    const [iv, ct, mac] = d.data.slice(2).split('|').map((s) => Buffer.from(s, 'base64'));
    eq(nc.createHmac('sha256', ex('mac')).update(iv).update(ct).digest('hex'), mac.toString('hex'), 'MAC');
    const c = nc.createDecipheriv('aes-256-cbc', ex('enc'), iv);
    eq(JSON.parse(Buffer.concat([c.update(ct), c.final()])).items[0].login.password, 'GEHEIM', 'Inhalt');
    eq((await t.send({ cmd: 'import', json: x.json })).code, 'needPassword', 'Import fragt nach dem Passwort');
    eq((await t.send({ cmd: 'import', json: x.json, password: 'falsch' })).error, 'Falsches Export-Passwort', 'falsches Passwort');
    eq((await t.send({ cmd: 'import', json: x.json, password: 'Export Passwort' })).count, 1, 'Import');
    eq(t.w.text_decrypt(JSON.parse(t.session).user, posted.ciphers[0].name), 'Bank', 'importierter Eintrag');
  },

  async 'CSV-Import'() {
    const t = await background(none);
    const p = (csv) => JSON.parse(t.run(`JSON.stringify(parseCsvExport(${JSON.stringify(csv)}))`));
    const short = (d) => d.items.map((i) => [i.type, i.name, i.login && i.login.uris.map((u) => u.uri).join(), i.login && i.login.username, i.login && i.login.password, i.login && i.login.totp, i.notes]);
    eq(short(p('name,url,username,password,note\r\nShop,https://a.example/x,bob,"p,""w""\nzwei",\r\n')), [[1, 'Shop', 'https://a.example/x', 'bob', 'p,"w"\nzwei', null, null]], 'Chrome, mit Anführungszeichen und Umbruch');
    eq(short(p('\uFEFFTitle,URL,Username,Password,Notes,OTPAuth\nA,https://a.example,u,p,n,otpauth://totp/x?secret=AAAA\n')), [[1, 'A', 'https://a.example', 'u', 'p', 'otpauth://totp/x?secret=AAAA', 'n']], 'Safari');
    eq(short(p('"url","username","password","httpRealm"\n"https://ff.example","u","p",""')), [[1, 'ff.example', 'https://ff.example', 'u', 'p', null, null]], 'Firefox ohne Namen');
    const bw = p('folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\nArbeit,1,login,A,,,1,"https://a.example,https://b.example",u,p,\n,,note,N,Text,,0,,,,\n');
    eq(short(bw), [[1, 'A', 'https://a.example,https://b.example', 'u', 'p', null, null], [2, 'N', undefined, undefined, undefined, undefined, 'Text']].map((r) => r.map((x) => x ?? null)), 'Bitwarden');
    eq([bw.folders.map((f) => f.name), bw.items[0].folderId === bw.folders[0].id, bw.items[0].favorite, bw.items[0].reprompt], [['Arbeit'], true, true, 1], 'Bitwarden: Ordner, Favorit, Abfrage');
    eq(short(p('Titel;Benutzername;Passwort;Website\nA;u;p;https://a.example\n')), [[1, 'A', 'https://a.example', 'u', 'p', null, null]], 'Semikolon, deutsche Spalten');
    eq((await t.send({ cmd: 'import', json: 'foo,bar\n1,2\n' })).ok, false, 'CSV ohne Passwortspalte wird abgelehnt');
  },

  async 'Speichern-Hinweis auf der Seite'() {
    const msgs = [];
    let has = false;
    const t = await background(async (u, i) => (u.endsWith('/config') ? json({}, 404) : json({ ...JSON.parse(i.body), id: 'neu' })), {
      tabs: {
        get: async (id) => ({ id, status: 'complete', url: TAB.url }),
        sendMessage: async (id, m, o) => {
          msgs.push([id, m, o]);
          if (m.evt === 'saveBar' && m.token) has = true;
          return m.evt === 'saveBar' ? { has } : { ok: true };
        },
      },
    });
    t.send({ cmd: 'submitted', username: 'bob', password: 'NEU' }, WEB);
    await wait(1700);
    const shown = msgs.filter(([, m]) => m.token);
    eq([shown.length, shown[0] && shown[0][0], shown[0] && shown[0][2]], [1, 3, { frameId: 0 }], 'genau ein Hinweis im richtigen Tab');
    const token = shown[0][1].token;
    eq(JSON.stringify(msgs).includes('NEU'), false, 'Passwort geht nicht an die Seite');
    eq((await t.send({ cmd: 'saveInfo', token: 'falsch' }, frame('save.html'))).ok, false, 'falsches Token');
    const info = await t.send({ cmd: 'saveInfo', token }, frame('save.html'));
    eq([info.kind, info.host, info.username, info.password], ['new', 'x.example', 'bob', undefined], 'Angaben im Hinweis');
    eq((await t.send({ cmd: 'saveInfo', token }, frame('save.html', 9))).ok, false, 'Token gilt nur für das erste Fenster');
    eq((await t.send({ cmd: 'list' }, frame('save.html'))).ok, false, 'Hinweis darf keine anderen Befehle senden');
    eq((await t.send({ cmd: 'saveAct', token, action: 'save', ts: info.ts }, frame('save.html'))).ok, true, 'Speichern');
    eq(t.vault().ciphers.map((c) => c.id), ['neu'], 'Eintrag gespeichert');
    // schon bekannt bzw. abgeschaltet → kein Hinweis
    for (const [settings, password] of [[{}, 'NEU'], [{ saveBar: false }, 'ANDERS']]) {
      msgs.length = 0;
      has = false;
      await t.L.set({ settings });
      t.send({ cmd: 'submitted', username: 'bob', password }, WEB);
      await wait(1000);
      eq(msgs.length, 0, 'kein Hinweis: ' + JSON.stringify(settings));
    }
  },

  async 'Verdeckte Fenster lösen nichts aus'() {
    let ok = false;
    const filled = [];
    const t = await background(none, {
      tabs: { get: async (id) => ({ id, url: TAB.url }), sendMessage: async (id, m) => (m.evt === 'frameCheck' ? { ok } : undefined) },
      scripting: { executeScript: async (o) => (filled.push(o), [{ result: true }]) },
    });
    await t.setItems([['a', login('A', 'p', 'https://x.example')]]);
    await t.send({ cmd: 'inlineToken', token: 'tok' }, WEB);
    eq((await t.send({ cmd: 'inlineList', token: 'tok' }, frame('inline.html'))).items.length, 1, 'Menü');
    eq((await t.send({ cmd: 'inlineList', token: 'tok' }, frame('inline.html', 8))).ok, false, 'zweites Fenster mit demselben Token');
    eq([(await t.send({ cmd: 'inlineFill', token: 'tok', id: 'a' }, frame('inline.html'))).ok, filled.length], [false, 0], 'verdeckt: nicht ausgefüllt');
    ok = true;
    eq([(await t.send({ cmd: 'inlineFill', token: 'tok', id: 'a' }, frame('inline.html'))).ok, filled.length], [true, 1], 'sichtbar: ausgefüllt');
  },

  async 'Sperren: Bildschirmsperre und verpasster Timer'() {
    const fns = [];
    const t = await background(none, { idle: { onStateChanged: { addListener: (f) => fns.push(f) } } });
    const open = async () => (await t.send({ cmd: 'status' })).state;
    await fns[0]('idle');
    eq(await open(), 'unlocked', 'bloße Inaktivität sperrt nicht');
    await fns[0]('locked');
    eq(await open(), 'locked', 'Bildschirmsperre sperrt');
    await t.S.set({ ['s:' + A]: t.session });
    await t.L.set({ settings: { lockOnIdle: false } });
    await fns[0]('locked');
    eq(await open(), 'unlocked', 'abgeschaltet');
    await t.run('touch()');
    eq(t.S.d.lockAt > Date.now() + 14 * 60000, true, 'Frist gespeichert');
    // Timer während des Ruhezustands verpasst: erste Anfrage danach sieht einen gesperrten Tresor.
    await t.S.set({ lockAt: Date.now() - 1000 });
    eq((await t.send({ cmd: 'list' })).error, 'Tresor ist gesperrt', 'Frist abgelaufen');
    eq([await open(), t.S.d['s:' + A]], ['locked', undefined], 'Sitzung gelöscht');
    await t.run(`afterUnlock(${JSON.stringify(t.session)}, '${A}')`);
    eq(await open(), 'unlocked', 'danach wieder normal entsperrbar');
  },

  async 'Einstellungen für Webseiten'() {
    const t = await background(none);
    await t.L.set({ settings: { inline: true, neverDomains: ['geheim.example'] } });
    eq(await t.send({ cmd: 'pageSettings' }, WEB), { inline: true, badge: false, autoFill: false }, 'nur die drei Schalter');
  },
}));
