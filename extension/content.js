// Minimaler Content-Script (nur Top-Frame). Beim Laden passiert fast nichts:
// ein querySelector, dazu passive Listener. Alles Weitere erst bei Nutzerinteraktion.
(() => {
  'use strict';
  const say = (m) => {
    try {
      browser.runtime.sendMessage(m).catch(() => {});
    } catch {}
  };
  const CHROME = globalThis.RW_PLATFORM === 'chrome';
  // In Chrome ist storage.local für Content-Scripts gesperrt: Schalter beim Hintergrund erfragen (weckt ihn,
  // deshalb nur auf Seiten mit Login-Feldern).
  const opts = () =>
    (CHROME ? browser.runtime.sendMessage({ cmd: 'pageSettings' }) : browser.storage.local.get('settings').then((r) => r.settings))
      .then((s) => s || {})
      .catch(() => ({}));
  const ready = (fn) => (document.readyState === 'loading' ? addEventListener('DOMContentLoaded', fn, { once: true }) : fn());

  // ---- 1. Abgeschickte Logins erkennen ("Speichern?" im Popup) ----
  let last = 0;
  const grab = (root) => {
    const scope = root && root.querySelectorAll ? root : document;
    const pws = [...scope.querySelectorAll('input[type=password]')].filter(
      (e) => e.value && !/one-time-code|cc-csc/.test(e.autocomplete || ''),
    );
    const pw = pws[0];
    if (!pw) return;
    // Mehrere Passwortfelder (Registrieren/Ändern): neu ist das ausgezeichnete, sonst das wiederholte,
    // sonst das zweite Feld. Das davon abweichende ist das bisherige Passwort.
    const fresh =
      pws.find((e) => /new-password/.test(e.autocomplete || '')) ||
      pws.find((e, i) => pws.some((x, j) => j > i && x.value === e.value)) ||
      pws[1] ||
      pw;
    const old = pws.find((e) => e.value !== fresh.value);
    const now = Date.now();
    if (now - last < 1500) return;
    last = now;
    const all = [...(pw.form || document).querySelectorAll('input')];
    let username = '';
    for (let i = all.indexOf(pw) - 1; i >= 0; i--) {
      const t = (all[i].getAttribute('type') || 'text').toLowerCase();
      if (/^(text|email|tel)$/.test(t) && all[i].value) {
        username = all[i].value;
        break;
      }
    }
    say({ cmd: 'submitted', url: location.href, username, password: fresh.value, oldPassword: old ? old.value : '' });
  };
  // Nur echte Nutzeraktionen (isTrusted): eine Seite soll keine Speichern-Abfragen fälschen können.
  addEventListener('submit', (e) => e.isTrusted && grab(e.target), true);
  addEventListener(
    'keydown',
    (e) => {
      if (!e.isTrusted) return;
      if (e.key === 'Escape') close();
      else if (e.key === 'Enter' && e.target && e.target.type === 'password') grab(e.target.form);
    },
    true,
  );
  addEventListener(
    'click',
    (e) => {
      if (!e.isTrusted) return;
      const b = e.target && e.target.closest && e.target.closest('button,input[type=submit],[role=button]');
      if (b) grab(b.form);
    },
    true,
  );

  // ---- 2. Passkey-Brücke laden (Chrome: macht der Hintergrund), optional Zähler / Auto-Ausfüllen ----
  if (!CHROME) {
    opts().then((s) => {
      if (s.passkeys === false || !window.PublicKeyCredential) return;
      const sc = document.createElement('script');
      sc.src = browser.runtime.getURL('passkey-page.js');
      sc.onload = sc.onerror = () => sc.remove();
      (document.head || document.documentElement).append(sc);
    });
  }
  ready(() => {
    if (document.querySelector('input[type=password]')) opts().then((s) => (s.badge || s.autoFill) && say({ cmd: 'loginPage' }));
  });

  // ---- 2a. Fenster der Erweiterung in der Seite ----
  // iframe in einem geschlossenen Shadow-Root (die Seite kommt weder an die Adresse mit dem Token noch an das
  // iframe) und im Top-Layer (die Seite kann nichts darüberlegen, was nicht selbst dorthin gehoben wird).
  function mount(page, hash, css) {
    const host = document.createElement('div');
    const base = 'all:initial;display:block;position:fixed;margin:0;padding:0;overflow:hidden;box-sizing:border-box;' +
      'border:1px solid rgba(128,128,128,.5);box-shadow:0 8px 30px rgba(0,0,0,.3);background:#fff;z-index:2147483647;inset:auto;' + css;
    host.style.cssText = base.replace(/;/g, ' !important;');
    const frame = document.createElement('iframe');
    frame.src = browser.runtime.getURL(page) + '#' + hash;
    frame.style.cssText = 'display:block;border:0;width:100%;height:100%;color-scheme:light dark';
    host.attachShadow({ mode: 'closed' }).append(frame);
    document.documentElement.append(host);
    try {
      host.popover = 'manual';
      host.showPopover();
    } catch {} // ältere Browser: nur z-index
    return {
      host,
      is: (e) => e.source === frame.contentWindow,
      height: (h) => host.style.setProperty('height', h + 'px', 'important'),
      remove: () => host.remove(),
    };
  }
  // Ist das Fenster unverändert sichtbar? Der Hintergrund fragt vor jeder Aktion (Schutz vor Clickjacking).
  function genuine(w) {
    if (!w || !w.host.isConnected) return false;
    let top = false;
    try {
      top = w.host.matches(':popover-open');
    } catch {}
    // Im Top-Layer wirken Effekte der Eltern nicht; sonst alle Vorfahren prüfen.
    for (let e = w.host; e; e = top ? null : e.parentElement) {
      const c = getComputedStyle(e);
      if (Number(c.opacity) < 1 || c.visibility !== 'visible' || c.display === 'none') return false;
      for (const k of ['filter', 'clipPath', 'transform', 'scale', 'rotate', 'maskImage']) if (c[k] && c[k] !== 'none') return false;
      if (c.mixBlendMode !== 'normal') return false;
    }
    const r = w.host.getBoundingClientRect();
    const [x0, x1] = [Math.max(r.left, 0), Math.min(r.right, innerWidth)];
    const [y0, y1] = [Math.max(r.top, 0), Math.min(r.bottom, innerHeight)];
    if (x1 - x0 < 150 || y1 - y0 < 25) return false;
    return [[0.1, 0.2], [0.9, 0.2], [0.5, 0.5], [0.1, 0.8], [0.9, 0.8]].every(
      ([fx, fy]) => document.elementFromPoint(x0 + (x1 - x0) * fx, y0 + (y1 - y0) * fy) === w.host,
    );
  }
  browser.runtime.onMessage.addListener((m, sender, respond) => {
    if (!m || sender.id !== browser.runtime.id || sender.tab) return;
    if (m.evt === 'frameCheck') {
      const ok = genuine({ inline: frame, passkey: pkFrame, save: bar }[m.kind]);
      if (ok && m.kind === 'inline') closeMuted(); // vor dem Ausfüllen, das den Fokus verschiebt
      respond({ ok });
    } else if (m.evt === 'saveBar') {
      if (m.token && !bar) bar = mount('save.html', m.token, 'top:14px;right:14px;width:340px;height:120px;border-radius:10px;');
      respond({ has: !!bar });
    }
  });

  // ---- 2b. „Speichern?“ nach dem Absenden ----
  let bar = null;
  addEventListener('message', (e) => {
    if (!bar || !bar.is(e) || !e.data) return;
    if (e.data.rw === 'close') {
      bar.remove();
      bar = null;
    } else if (e.data.rw === 'size') bar.height(Math.max(60, Math.min(260, Number(e.data.h) || 120)));
  });

  // ---- 2c. Passkeys: Anfragen des Seiten-Skripts an RustWarden weiterreichen, Dialog als iframe zeigen ----
  let pkFrame = null;
  let pkDone = null;
  function pkDialog(reqId) {
    return new Promise((resolve) => {
      if (pkFrame) pkFrame.remove();
      const f = (pkFrame = mount('passkey.html', reqId, 'top:14px;right:14px;width:340px;height:150px;max-height:80vh;border-radius:10px;'));
      const timer = setTimeout(() => pkDone && pkDone(), 120000);
      pkDone = async () => {
        clearTimeout(timer);
        pkDone = null;
        f.remove();
        if (pkFrame === f) pkFrame = null;
        try {
          resolve((await browser.runtime.sendMessage({ cmd: 'pkResult', reqId })) || { error: 'NotAllowedError' });
        } catch {
          resolve({ error: 'NotAllowedError' });
        }
      };
    });
  }
  addEventListener('message', async (e) => {
    if (pkFrame && pkFrame.is(e) && e.data) {
      if (e.data.rw === 'pkDone' && pkDone) pkDone();
      else if (e.data.rw === 'pkSize') pkFrame.height(Math.max(110, Math.min(460, Number(e.data.h) || 150)));
      return;
    }
    if (e.source !== window || !e.data || e.data.rwpk !== 'req') return;
    const reply = (r) => postMessage({ rwpk: 'res', n: e.data.n, r }, location.origin);
    let b;
    try {
      b = await browser.runtime.sendMessage({ cmd: 'pkBegin', kind: e.data.kind, options: e.data.options });
    } catch {
      b = null;
    }
    if (!b || !b.reqId) return reply(b || { fallback: true });
    reply(await pkDialog(b.reqId));
  });

  // ---- 3. Optional: Inline-Menü unter Login-Feldern (iframe der Erweiterung, für die Seite nicht lesbar) ----
  let inline; // wird erst beim ersten Fokus auf ein Login-Feld aus den Einstellungen gelesen
  let frame = null;
  let mute = 0;
  function close() {
    if (frame) frame.remove();
    frame = null;
  }
  function closeMuted() {
    mute = Date.now() + 2500; // Fokus-Ereignisse des Ausfüllens nicht als neuen Anlass werten
    close();
  }
  // Einmal-Token pro Menü: nur von uns geöffnete iframes erhalten Zugriff (keine fremden iframes,
  // die inline.html selbst einbetten).
  async function open(t) {
    close();
    const token = [...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, '0')).join('');
    try {
      await browser.runtime.sendMessage({ cmd: 'inlineToken', token });
    } catch {
      return;
    }
    if (document.activeElement !== t) return;
    close();
    const r = t.getBoundingClientRect();
    const w = Math.max(240, Math.min(r.width, 380));
    const left = Math.max(4, Math.min(r.left, innerWidth - w - 4));
    frame = mount('inline.html', token, `left:${left}px;top:${r.bottom + 3}px;width:${w}px;height:44px;border-radius:8px;`);
  }
  addEventListener(
    'focusin',
    async (e) => {
      const t = e.target;
      if (!t || t.tagName !== 'INPUT' || Date.now() < mute) return;
      const ty = (t.getAttribute('type') || 'text').toLowerCase();
      if (!/^(text|email|password)$/.test(ty)) return;
      if (
        ty !== 'password' &&
        !document.querySelector('input[type=password]') &&
        !/user|e.?mail|login/i.test(`${t.name} ${t.id} ${t.autocomplete || ''}`)
      )
        return;
      if (inline === undefined) inline = !!(await opts()).inline;
      if (inline && document.activeElement === t) open(t);
    },
    true,
  );
  addEventListener('mousedown', (e) => frame && e.target !== frame.host && close(), true);
  addEventListener('scroll', () => frame && close(), true);
  addEventListener('resize', () => frame && close());
  addEventListener('message', (e) => {
    if (!frame || !frame.is(e) || !e.data) return;
    if (e.data.rw === 'close') closeMuted();
    else if (e.data.rw === 'size') frame.height(Math.max(36, Math.min(230, Number(e.data.h) || 44)));
  });
})();
