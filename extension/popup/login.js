'use strict';

// ---------- Anmeldung ----------

function viewLogin(adding) {
  const region = el(
    'select',
    { onchange: () => (base.style.display = region.value === 'self' ? '' : 'none') },
    el('option', { value: 'us' }, 'bitwarden.com'),
    el('option', { value: 'eu' }, 'bitwarden.eu'),
    el('option', { value: 'self' }, 'Selbst gehostet (z. B. Vaultwarden)'),
  );
  const base = el('input', { type: 'url', placeholder: 'https://vault.example.com', style: 'display:none;margin-top:6px' });
  const email = el('input', { type: 'email', autocomplete: 'username', placeholder: 'name@example.com' });
  const pw = el('input', { type: 'password', autocomplete: 'current-password' });
  const btn = el('button', { class: 'primary' }, 'Anmelden');
  try {
    const last = JSON.parse(localStorage.getItem('lastLogin') || '{}');
    if (last.region) region.value = last.region;
    if (last.base) base.value = last.base;
    if (last.email) email.value = last.email;
    base.style.display = region.value === 'self' ? '' : 'none';
  } catch {}
  render(
    el(
      'main',
      {},
      el('div', { class: 'brand' }, 'Rust', el('span', {}, 'Warden')),
      el(
        'form',
        {
          onsubmit: busy(btn, async () => {
            const server = { region: region.value, base: base.value.trim() };
            try {
              localStorage.setItem('lastLogin', JSON.stringify({ ...server, email: email.value.trim() }));
            } catch {}
            const r = await send('login', { server, email: email.value, password: pw.value });
            await afterLogin(r);
          }),
        },
        el('label', {}, 'Server'),
        region,
        base,
        el('label', {}, 'E-Mail'),
        email,
        el('label', {}, 'Master-Passwort'),
        pw,
        el('div', { class: 'btns' }, btn),
      ),
      adding && el('p', { class: 'center' }, el('button', { class: 'link', onclick: () => start() }, 'Abbrechen')),
    ),
  );
  (email.value && !adding ? pw : email).focus();
}

async function afterLogin(r) {
  if (r.step === 'twoFactor') viewTwoFactor(r);
  else if (r.step === 'newDevice') viewNewDevice();
  else await viewMain();
}

function viewTwoFactor(st) {
  const names = { 0: 'Authenticator-App', 1: 'E-Mail', 3: 'YubiKey' };
  const usable = (st.providers || []).map(String).filter((p) => names[p]);
  const cancel = el('button', { type: 'button', class: 'link', onclick: async () => (await send('cancelLogin'), start()) }, 'Abbrechen');
  if (!usable.length) {
    render(
      header('Zwei-Faktor-Anmeldung'),
      el('main', {}, el('p', {}, 'Für dieses Konto sind nur Verfahren aktiv, die RustWarden noch nicht unterstützt (Duo, WebAuthn/Passkey).'), cancel),
    );
    return;
  }
  const sent = new Set();
  const mailCode = async () => {
    try {
      await send('emailCode');
      toast('Code per E-Mail gesendet');
    } catch (e) {
      toast(e.message);
    }
  };
  const resend = el('button', { type: 'button', class: 'link', onclick: mailCode }, 'Code erneut senden');
  const onProvider = () => {
    const isMail = provider.value === '1';
    resend.style.display = isMail ? '' : 'none';
    hint.textContent = isMail && st.emailHint ? `Code wird an ${st.emailHint} gesendet.` : '';
    if (isMail && !sent.has('1')) {
      sent.add('1');
      mailCode();
    }
  };
  const provider = el('select', { onchange: onProvider }, usable.map((p) => el('option', { value: p }, names[p])));
  const hint = el('div', { class: 'muted small' });
  const code = el('input', { autocomplete: 'one-time-code', placeholder: 'Code' });
  const remember = el('input', { type: 'checkbox' });
  const btn = el('button', { class: 'primary' }, 'Weiter');
  render(
    header('Zwei-Faktor-Anmeldung'),
    el(
      'main',
      {},
      el(
        'form',
        {
          onsubmit: busy(btn, async () => {
            const r = await send('login', {
              twoFactor: { provider: Number(provider.value), token: code.value, remember: remember.checked },
            });
            await afterLogin(r);
          }),
        },
        el('label', {}, 'Verfahren'),
        provider,
        hint,
        el('label', {}, 'Bestätigungscode'),
        code,
        el('label', { class: 'check' }, remember, 'Dieses Gerät merken'),
        el('div', { class: 'btns' }, btn),
        el('p', { class: 'inline', style: 'justify-content:space-between' }, cancel, resend),
      ),
    ),
  );
  onProvider();
  code.focus();
}

function viewNewDevice() {
  const code = el('input', { autocomplete: 'one-time-code', placeholder: 'Code aus der E-Mail' });
  const btn = el('button', { class: 'primary' }, 'Weiter');
  render(
    header('Neues Gerät bestätigen'),
    el(
      'main',
      {},
      el('p', {}, 'Der Server hat einen Bestätigungscode an deine E-Mail-Adresse gesendet.'),
      el(
        'form',
        { onsubmit: busy(btn, async () => afterLogin(await send('login', { newDeviceOtp: code.value }))) },
        code,
        el('div', { class: 'btns' }, btn),
      ),
      el('p', {}, el('button', { class: 'link', onclick: async () => (await send('cancelLogin'), start()) }, 'Abbrechen')),
    ),
  );
  code.focus();
}

function accountSwitcher(st) {
  const others = (st.accounts || []).filter((a) => a.id !== st.active);
  return el(
    'p',
    { class: 'center small' },
    others.map((a) =>
      el(
        'button',
        { class: 'link', style: 'display:block;margin:5px auto', onclick: async () => (await send('switchAccount', { id: a.id }), start()) },
        `Wechseln zu ${a.email}`,
      ),
    ),
    el('button', { class: 'link', onclick: () => viewLogin(true) }, 'Konto hinzufügen'),
  );
}

function viewLocked(st) {
  const pw = el('input', { type: 'password', autocomplete: 'current-password', placeholder: 'Master-Passwort' });
  const btn = el('button', { class: st.hasPin ? '' : 'primary' }, 'Entsperren');
  const pin = st.hasPin ? el('input', { type: 'password', autocomplete: 'off', placeholder: 'PIN' }) : null;
  const pinBtn = el('button', { class: 'primary' }, 'Mit PIN entsperren');
  render(
    el(
      'main',
      {},
      el('div', { class: 'brand' }, 'Rust', el('span', {}, 'Warden')),
      el('p', { class: 'center muted' }, st.email),
      st.hasBio &&
        el(
          'div',
          { class: 'btns' },
          el('button', { class: 'primary', onclick: busy(null, async () => (await send('unlockBio'), start())) }, 'Mit Touch ID entsperren'),
        ),
      pin &&
        el(
          'form',
          { onsubmit: busy(pinBtn, async () => (await send('unlockPin', { pin: pin.value }), start())) },
          el('label', {}, 'PIN'),
          pin,
          el('div', { class: 'btns' }, pinBtn),
        ),
      el(
        'form',
        { onsubmit: busy(btn, async () => (await send('unlock', { password: pw.value }), start())) },
        el('label', {}, 'Master-Passwort'),
        pw,
        el('div', { class: 'btns' }, btn),
      ),
      el('p', { class: 'center' }, el('button', { class: 'link', onclick: async () => (await send('logout'), start()) }, 'Abmelden')),
      accountSwitcher(st),
    ),
  );
  (pin || pw).focus();
  // Touch ID sofort anfragen (einmal pro Öffnen; nach Abbruch bleiben Knopf, PIN und Passwort).
  if (st.hasBio && st.bioAuto && !bioPrompted) {
    bioPrompted = true;
    send('unlockBio')
      .then(() => start())
      .catch((e) => e.code !== 'cancelled' && toast(e.message));
  }
}
