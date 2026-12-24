'use strict';

// ---------- Ausfüllen ----------

async function totpFor(v) {
  if (!v.login || !v.login.totp) return null;
  const c = await core();
  return JSON.parse(c.totp(v.login.totp, Math.floor(Date.now() / 1000)));
}

async function fillData(v) {
  if (v.type === 1) {
    let totp = null;
    try {
      totp = (await totpFor(v))?.code || null;
    } catch {}
    return { kind: 'login', username: v.login?.username || '', password: v.login?.password || '', totp };
  }
  if (v.type === 3) {
    const c = v.card || {};
    const mm = c.expMonth ? String(c.expMonth).padStart(2, '0') : '';
    const yy = c.expYear ? String(c.expYear).slice(-2) : '';
    return {
      kind: 'rules',
      rules: [
        ['cc-name', 'card.?holder|name.?on.?card|cc.?name|karteninhaber', c.cardholderName],
        ['cc-number', 'card.?(number|no|nr|num)|cc.?num|kartennummer', c.number],
        ['cc-exp-month', 'exp.*(month|mm|mon)|monat', mm],
        ['cc-exp-year', 'exp.*(year|yy|jahr)', c.expYear],
        ['cc-exp', 'expir|exp.?date|ablauf|gültig|valid', mm && yy ? `${mm}/${yy}` : ''],
        ['cc-csc', 'cvc|cvv|csc|security.?code|prüf', c.code],
      ],
    };
  }
  if (v.type === 4) {
    const i = v.identity || {};
    const full = [i.firstName, i.middleName, i.lastName].filter(Boolean).join(' ');
    return {
      kind: 'rules',
      rules: [
        ['honorific-prefix', 'salutation|anrede|^title|prefix', i.title],
        ['given-name', 'first.?name|vorname|given', i.firstName],
        ['additional-name', 'middle', i.middleName],
        ['family-name', 'last.?name|nachname|surname|family', i.lastName],
        ['name', 'full.?name|your.?name', full],
        ['email', 'e.?mail', i.email],
        ['tel', 'phone|telefon|mobil', i.phone],
        ['organization', 'company|firma|organi[sz]ation', i.company],
        ['address-line2', 'address.?(line)?.?2|adresszusatz', i.address2],
        ['address-line3', 'address.?(line)?.?3', i.address3],
        ['address-line1', 'address.?(line)?.?1|street|stra(ß|ss)e', i.address1],
        ['street-address', '^address|adresse', i.address1],
        ['address-level2', 'city|town|ort|stadt', i.city],
        ['address-level1', 'state|province|region|bundesland', i.state],
        ['postal-code', 'zip|postal|plz|postcode', i.postalCode],
        ['country-name', 'country|land', i.country],
        ['country', '', i.country],
        ['username', 'user.?name|benutzer|login', i.username],
      ],
    };
  }
  return null;
}

// Wird in die Seite injiziert – muss vollständig in sich geschlossen sein.
function fillPage(d) {
  // Nur Top-Frame und same-origin-Frames befüllen (kein Abgreifen über fremde iframes) – und nur,
  // wenn die Seite noch dieselbe ist, für die der Eintrag ausgewählt wurde (Navigation dazwischen).
  try {
    if (window.top !== window) void window.top.location.href;
  } catch {
    return false;
  }
  if (location.origin !== d.origin) return false;
  const visible = (e) => {
    const r = e.getBoundingClientRect();
    return r.width > 0 && r.height > 0 && getComputedStyle(e).visibility !== 'hidden' && !e.disabled && !e.readOnly;
  };
  const set = (e, v) => {
    if (v == null || v === '') return false;
    v = String(v);
    if (e.tagName === 'SELECT') {
      // Andere Schreibweisen (04/4, 2030/30) nur für Zahlen: aus „Spain“ würde sonst über „in“ India.
      const cands = /^\d+$/.test(v) ? [v, v.replace(/^0/, ''), v.padStart(2, '0'), v.slice(-2)] : [v.trim().toLowerCase()];
      const o = cands
        .map((c) => [...e.options].find((o) => o.value.trim().toLowerCase() === c || o.text.trim().toLowerCase() === c))
        .find(Boolean);
      if (!o) return false;
      e.value = o.value;
    } else {
      e.focus();
      const proto = e.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
      Object.getOwnPropertyDescriptor(proto, 'value').set.call(e, v);
    }
    for (const t of ['input', 'change']) e.dispatchEvent(new Event(t, { bubbles: true }));
    return true;
  };
  const typeOf = (e) => (e.getAttribute('type') || 'text').toLowerCase();
  const all = [...document.querySelectorAll('input,select,textarea')].filter(visible);
  const texts = all.filter((e) => e.tagName === 'INPUT' && /^(text|email|tel|number)$/.test(typeOf(e)));
  const hint = (e) => `${e.name} ${e.id} ${e.getAttribute('placeholder') || ''} ${e.getAttribute('aria-label') || ''}`;
  let n = 0;

  if (d.kind === 'login') {
    const isOtp = (e) =>
      e.autocomplete === 'one-time-code' ||
      /otp|totp|2fa|mfa|one.?time|verification.?code|authenticator/i.test(hint(e)) ||
      (e.maxLength === 6 && e.inputMode === 'numeric');
    const pws = all.filter((e) => e.tagName === 'INPUT' && typeOf(e) === 'password');
    const pw = pws.find((e) => e.autocomplete !== 'new-password') || pws[0];
    let user = null;
    if (pw) {
      const before = texts.filter((e) => !isOtp(e) && all.indexOf(e) < all.indexOf(pw));
      user = before.filter((e) => pw.form && e.form === pw.form).pop() || before.pop() || null;
    } else {
      user =
        texts.find(
          (e) =>
            !isOtp(e) &&
            (/username|email/.test(e.autocomplete || '') ||
              typeOf(e) === 'email' ||
              /user|e.?mail|login|ident|account|kennung|benutzer/i.test(hint(e))),
        ) || null;
    }
    if (user && set(user, d.username)) n++;
    if (pw && set(pw, d.password)) n++;
    if (d.totp) {
      const otp = texts.find(isOtp);
      if (otp && set(otp, d.totp)) n++;
    }
    return n > 0;
  }

  const fields = all.filter((e) => e.tagName !== 'INPUT' || /^(text|email|tel|number)$/.test(typeOf(e)));
  for (const e of fields) {
    const ac = (e.getAttribute('autocomplete') || '').toLowerCase().trim().split(/\s+/).pop();
    const h = hint(e);
    const rule = d.rules.find((r) => r[2] && ((ac && ac === r[0]) || (r[1] && new RegExp(r[1], 'i').test(h))));
    if (rule && set(e, rule[2])) n++;
  }
  return n > 0;
}

// Zugangsdaten, die für https gespeichert sind, nicht in eine unverschlüsselte (http) Seite schreiben.
function insecureFor(view, url) {
  if (view.type !== 1 || !/^http:/i.test(url)) return false;
  const uris = ((view.login && view.login.uris) || []).map((u) => u && u.uri).filter(Boolean);
  return uris.some((u) => /^https:/i.test(u)) && !uris.some((u) => /^http:/i.test(u));
}

// `url`: Seite, für die der Eintrag ausgewählt wurde. Ausgefüllt wird nur in Frames mit genau dieser Origin.
async function fill(id, tabId, url, { allowHttp = false } = {}) {
  const view = await getView(id);
  let origin;
  try {
    origin = new URL(url).origin;
  } catch {
    throw new Error('Unbekannte Seite');
  }
  if (!/^https?:/.test(origin)) throw new Error('Auf dieser Seite kann nicht ausgefüllt werden');
  if (!allowHttp && insecureFor(view, url)) {
    const e = new Error('Unverschlüsselte Verbindung (http) – Ausfüllen abgebrochen');
    e.code = 'insecure';
    throw e;
  }
  const data = await fillData(view);
  if (!data) throw new Error('Dieser Eintragstyp kann nicht ausgefüllt werden');
  data.origin = origin;
  let res;
  try {
    res = await browser.scripting.executeScript({ target: { tabId, allFrames: true }, func: fillPage, args: [data] });
  } catch {
    res = await browser.scripting.executeScript({ target: { tabId }, func: fillPage, args: [data] });
  }
  return { filled: (res || []).some((r) => r && r.result), totp: data.totp || null };
}

async function autofillTab(tab) {
  if (!tab) return;
  if (!(await getSession())) {
    await browser.action.openPopup();
    return;
  }
  const m = (await suggestionsFor(tab.url)).list.filter((v) => v.reprompt !== 1);
  if (m.length) {
    await fill(m[0].id, tab.id, tab.url).catch(() => browser.action.openPopup());
    await touch();
  } else {
    await browser.action.openPopup();
  }
}
