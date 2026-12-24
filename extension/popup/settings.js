'use strict';

// ---------- Einstellungen ----------

function saveExport(x, how) {
  download(`rustwarden-export-${new Date().toISOString().slice(0, 10)}.json`, x.json, 'application/json');
  toast(`${x.count} Einträge exportiert (${how})`);
}

async function viewSettings() {
  let r;
  try {
    r = await send('getSettings');
  } catch (e) {
    return toast(e.message);
  }
  const s = r.settings;
  const save = (patch) => send('setSettings', { settings: patch }).catch((e) => toast(e.message));
  const select = (key, options, onSaved) => {
    const sel = el(
      'select',
      {
        value: String(s[key]),
        onchange: () => {
          const v = options.find((o) => String(o[0]) === sel.value)[0];
          save({ [key]: v });
          if (onSaved) onSaved(v);
        },
      },
      options.map(([v, n]) => el('option', { value: v }, n)),
    );
    return sel;
  };
  const toggle = (key, label, hint) => {
    const c = el('input', { type: 'checkbox', onchange: () => save({ [key]: c.checked }) });
    c.checked = !!s[key];
    return [el('label', { class: 'check' }, c, label), hint && el('p', { class: 'muted small hint' }, hint)];
  };
  const section = (title) => el('h2', { class: 'group' }, title);
  const neverBox = el('div');
  const drawNever = () =>
    neverBox.replaceChildren(
      ...(s.neverDomains.length
        ? s.neverDomains.map((d) =>
            el(
              'div',
              { class: 'field' },
              el('div', { class: 'body' }, el('div', { class: 'v' }, d)),
              el(
                'button',
                {
                  class: 'icon small-icon',
                  title: 'Entfernen',
                  onclick: async () => {
                    s.neverDomains = s.neverDomains.filter((x) => x !== d);
                    await save({ neverDomains: s.neverDomains });
                    drawNever();
                  },
                },
                icon('x'),
              ),
            ),
          )
        : [el('p', { class: 'muted small' }, 'Keine – Speichern wird überall angeboten.')]),
    );
  drawNever();
  const neverInput = el('input', { type: 'text', placeholder: 'example.com' });
  const act = (label, fn, cls) => el('button', { class: cls || '', onclick: busy(null, fn) }, label);
  const again = async (msg) => (toast(msg), viewSettings());

  const pinInput = el('input', { type: 'password', placeholder: 'Neue PIN (mind. 4 Zeichen)', autocomplete: 'off' });
  const pinPersist = el('input', { type: 'checkbox' });
  const folderName = el('input', { type: 'text', placeholder: 'Neuer Ordner' });
  const srvName = (srv) => (!srv ? '' : srv.region === 'self' ? srv.base : srv.region === 'eu' ? 'bitwarden.eu' : 'bitwarden.com');
  const syncInfo = el('span', { class: 'muted small' }, r.lastSync ? `Zuletzt: ${new Date(r.lastSync).toLocaleString('de-DE')}` : 'Noch nie');

  render(
    header('Einstellungen', {
      back: () => viewMain(),
      actions: !inTab && iconBtn('external', 'In Tab öffnen', () => openTab('settings')),
    }),
    el(
      'main',
      {},
      el('label', {}, 'Konten'),
      (r.accounts || []).map((a) =>
        el(
          'div',
          { class: 'field' },
          el('div', { class: 'body' }, el('div', { class: 'v' }, a.email), el('div', { class: 'k' }, srvName(a.server))),
          a.id === r.active
            ? el('span', { class: 'muted small' }, 'aktiv')
            : el('button', { onclick: async () => (await send('switchAccount', { id: a.id }), start()) }, 'Wechseln'),
        ),
      ),
      el('button', { class: 'link', onclick: () => viewLogin(true) }, '+ Konto hinzufügen'),

      section('Kontosicherheit'),
      el('label', {}, 'Tresor-Timeout'),
      select('timeout', [
        [1, '1 Minute'],
        [5, '5 Minuten'],
        [15, '15 Minuten'],
        [30, '30 Minuten'],
        [60, '1 Stunde'],
        [240, '4 Stunden'],
        [0, 'Beim Neustart des Browsers'],
      ]),
      el('label', {}, 'Timeout-Aktion'),
      select('timeoutAction', [
        ['lock', 'Sperren'],
        ['logout', 'Abmelden'],
      ]),
      el('p', { class: 'muted small hint' }, 'Abmelden entfernt die lokalen Tresordaten aller Konten; danach ist eine neue Anmeldung (mit Zwei-Faktor) nötig.'),
      el('label', {}, 'Entsperren mit PIN'),
      r.hasPin
        ? act('PIN entfernen', async () => (await send('clearPin'), again('PIN entfernt')))
        : el(
            'div',
            {},
            el('div', { class: 'inline' }, pinInput, act('Festlegen', async () => (await send('setPin', { pin: pinInput.value, persist: pinPersist.checked }), again('PIN festgelegt')))),
            el('label', { class: 'check' }, pinPersist, 'Auch nach Browser-Neustart (PIN ab 8 Zeichen)'),
          ),
      el(
        'p',
        { class: 'muted small hint' },
        r.hasPin && r.pinPersist
          ? 'Die PIN ist dauerhaft gespeichert. Wer Zugriff auf deine Dateien hat, kann sie offline durchprobieren.'
          : 'Standard: Nach einem Browser-Neustart ist einmal das Master-Passwort nötig. Dauerhaft gespeichert ist der PIN-geschützte Schlüssel offline angreifbar.',
      ),
      r.idleSupported && toggle('lockOnIdle', 'Bei Bildschirmsperre und Ruhezustand sperren'),
      el('label', {}, 'Passwort-Check'),
      act('Passwörter prüfen', () => viewHealth()),
      r.bioSupported && el('label', {}, 'Entsperren mit Touch ID'),
      r.bioSupported &&
        (r.hasBio
          ? act('Touch ID deaktivieren', async () => (await send('bioDisable'), again('Touch ID deaktiviert')))
          : act('Touch ID aktivieren', async () => (await send('bioEnable'), again('Touch ID aktiviert')))),
      r.bioSupported && r.hasBio && toggle('bioAutoPrompt', 'Beim Öffnen sofort nach Touch ID fragen'),

      section('Automatisches Ausfüllen'),
      el('label', {}, 'Standard-URI-Übereinstimmungserkennung'),
      select('defaultMatch', [
        [0, 'Basis-Domain'],
        [1, 'Host'],
        [2, 'Beginnt mit'],
        [3, 'Exakt'],
        [4, 'Regulärer Ausdruck'],
        [5, 'Nie'],
      ]),
      el('p', { class: 'muted small hint' }, 'Gilt für alle Websites eines Eintrags, bei denen „Standard“ eingestellt ist.'),
      toggle('autoCopyTotp', 'TOTP automatisch kopieren', 'Nach dem Ausfüllen eines Logins mit Einmalcode wird der Code in die Zwischenablage kopiert.'),
      toggle('autoFill', 'Beim Laden der Seite automatisch ausfüllen', 'Nur auf https-Seiten. Kostet etwas Leistung auf Seiten mit Login-Formular.'),
      toggle('inline', 'Auswahlmenü in Login-Feldern anzeigen'),
      toggle('badge', 'Anzahl passender Logins am Symbol anzeigen'),
      toggle(
        'rememberHost',
        'Verwendeten Login pro Subdomain merken',
        'Nach dem Ausfüllen wird auf derselben Adresse nur noch dieser Login vorgeschlagen; die übrigen bleiben über „weitere“ erreichbar.',
      ),
      r.rememberedHosts > 0 &&
        el(
          'div',
          { class: 'inline hint-row' },
          el('span', { class: 'muted small' }, `${r.rememberedHosts} ${r.rememberedHosts === 1 ? 'Zuordnung' : 'Zuordnungen'} gespeichert`),
          act('Alle vergessen', async () => (await send('forgetAllHosts'), again('Zuordnungen gelöscht'))),
        ),
      toggle('showCards', 'Karten unter „Diese Seite“ anzeigen'),
      toggle('showIdentities', 'Identitäten unter „Diese Seite“ anzeigen'),

      section('Benachrichtigungen'),
      toggle('addPrompt', 'Fragen, ob neue Logins hinzugefügt werden sollen'),
      toggle('updatePrompt', 'Fragen, ob geänderte Passwörter aktualisiert werden sollen'),
      toggle('saveBar', 'Direkt auf der Seite fragen', 'Sonst erscheint nur ein „+“ am Symbol und die Frage im Popup.'),
      toggle('passkeys', 'Passkeys in RustWarden speichern und verwenden'),
      el('label', {}, 'Ausgeschlossene Domains'),
      neverBox,
      el(
        'div',
        { class: 'inline' },
        neverInput,
        act('Hinzufügen', async () => {
          const d = neverInput.value.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/[/:].*$/, '');
          if (!d) return;
          if (!s.neverDomains.includes(d)) s.neverDomains = [...s.neverDomains, d];
          await save({ neverDomains: s.neverDomains });
          neverInput.value = '';
          drawNever();
        }),
      ),

      section('Darstellung'),
      el('label', {}, 'Design'),
      select(
        'theme',
        [
          ['system', 'Systemstandard'],
          ['light', 'Hell'],
          ['dark', 'Dunkel'],
        ],
        applyTheme,
      ),
      toggle('quickCopy', 'Schnellkopier-Aktionen in der Liste anzeigen'),

      section('Sonstiges'),
      el('label', {}, 'Zwischenablage leeren nach'),
      select('clipClear', [
        [0, 'Nie'],
        [30, '30 Sekunden'],
        [60, '1 Minute'],
        [120, '2 Minuten'],
        [300, '5 Minuten'],
      ]),

      el('label', {}, 'Synchronisierung'),
      el(
        'div',
        { class: 'inline' },
        act('Jetzt synchronisieren', async () => {
          await send('sync');
          syncInfo.textContent = `Zuletzt: ${new Date().toLocaleString('de-DE')}`;
          toast('Synchronisiert');
        }),
        syncInfo,
      ),

      el('label', {}, 'Ordner anlegen'),
      el(
        'div',
        { class: 'inline' },
        folderName,
        act('Anlegen', async () => {
          if (!folderName.value.trim()) return;
          await send('folder', { name: folderName.value.trim() });
          folderName.value = '';
          toast('Ordner angelegt');
        }),
      ),

      el('label', {}, 'Tresor exportieren / importieren'),
      el(
        'div',
        { class: 'btns', style: 'margin-top:0' },
        act('Exportieren (verschlüsselt)', async () => {
          if (!inTab) return openTab('settings');
          if (!(await askPassword())) return;
          const x = await askSecret({
            text: 'Passwort für die Export-Datei (mindestens 8 Zeichen). Ohne dieses Passwort ist die Datei nicht lesbar.',
            label: 'Export-Passwort',
            button: 'Exportieren',
            repeat: true,
            submit: (password) => send('export', { password }),
          });
          if (x) saveExport(x, 'verschlüsselt');
        }),
        act('Exportieren (unverschlüsselt)', async () => {
          if (!inTab) return openTab('settings');
          if (!(await askPassword())) return;
          saveExport(await send('export'), 'unverschlüsselt!');
        }),
        act('Importieren', async () => {
          if (!inTab) return openTab('settings');
          const file = await pickFile('.json,.csv,application/json,text/csv');
          if (!file) return;
          const json = await file.text();
          const x = await send('import', { json }).catch((e) => {
            if (e.code !== 'needPassword') throw e;
            return askSecret({ text: e.message, label: 'Export-Passwort', button: 'Importieren', submit: (password) => send('import', { json, password }) });
          });
          if (x) toast(`${x.count} Einträge importiert`);
        }),
      ),
      el(
        'p',
        { class: 'muted small hint' },
        'Import: Bitwarden-JSON (auch passwortgeschützt) sowie CSV aus Chrome, Safari, Firefox, Bitwarden, 1Password, LastPass und KeePassXC. CSV-Dateien enthalten Passwörter im Klartext – danach löschen.',
      ),

      el('label', {}, 'Tastenkürzel'),
      el('p', { class: 'muted small' }, '⌘⇧Y öffnet RustWarden · ⌘⇧L füllt den ersten passenden Login aus'),
      el(
        'div',
        { class: 'btns' },
        el('button', { onclick: async () => (await send('lock'), start()) }, 'Sperren'),
        el(
          'button',
          {
            class: 'danger',
            onclick: async () => {
              if (!confirm('Wirklich abmelden? Lokale Tresordaten dieses Kontos werden entfernt.')) return;
              await send('logout');
              start();
            },
          },
          'Abmelden',
        ),
      ),
    ),
  );
}
