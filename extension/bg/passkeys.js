'use strict';

// ---------- Passkeys (WebAuthn) ----------
// Format der gespeicherten Passkeys entspricht dem der offiziellen Clients (ECDSA P-256, PKCS#8 als base64url).

const utf8 = (s) => new TextEncoder().encode(s);
const b64uEnc = (u8) => b64url(toB64(u8));
const b64uDec = (s) => fromB64(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4));
const sha256 = async (u8) => new Uint8Array(await crypto.subtle.digest('SHA-256', u8));
function concat(...parts) {
  const arrs = parts.map((p) => (p instanceof Uint8Array ? p : new Uint8Array(p)));
  const out = new Uint8Array(arrs.reduce((n, a) => n + a.length, 0));
  let o = 0;
  for (const a of arrs) {
    out.set(a, o);
    o += a.length;
  }
  return out;
}
function guidBytes(g) {
  const hex = String(g).replace(/-/g, '');
  if (!/^[0-9a-f]{32}$/i.test(hex)) return null;
  return new Uint8Array(hex.match(/../g).map((h) => parseInt(h, 16)));
}
function credIdBytes(cred) {
  const id = String(cred.credentialId || '');
  try {
    return guidBytes(id) || b64uDec(id.replace(/^b64\./, ''));
  } catch {
    return null;
  }
}
// WebCrypto liefert r||s, WebAuthn verlangt DER.
function derSig(raw) {
  const int = (b) => {
    let i = 0;
    while (i < b.length - 1 && b[i] === 0) i++;
    b = b.subarray(i);
    return b[0] & 0x80 ? [2, b.length + 1, 0, ...b] : [2, b.length, ...b];
  };
  const r = int(raw.subarray(0, 32));
  const s = int(raw.subarray(32));
  return new Uint8Array([0x30, r.length + s.length, ...r, ...s]);
}
// rpId muss zum Host gehören und darf kein bloßes Suffix oberhalb der registrierbaren Domain sein.
// Zusätzlich: keine Hosts mit Schlusspunkt, keine IP-Adressen (außer 127.0.0.1) und kein öffentliches Suffix.
function rpIdOk(rpId, host) {
  if (typeof rpId !== 'string' || !rpId || rpId.endsWith('.') || host.endsWith('.')) return false;
  if (isIp(host) && host !== '127.0.0.1') return false;
  if (host === 'localhost' || host === '127.0.0.1') return rpId === host;
  const base = baseDomain(host);
  if (base === publicSuffix(host)) return false;
  return (host === rpId || host.endsWith('.' + rpId)) && (rpId === base || rpId.endsWith('.' + base));
}

async function passkeysFor(rpId, allow) {
  const out = [];
  for (const v of (await getViews()).ciphers) {
    if (v.type !== 1 || v.deletedDate || v.reprompt === 1 || !v.login) continue;
    for (const cred of v.login.fido2Credentials || []) {
      if (!cred || cred.rpId !== rpId) continue;
      const id = credIdBytes(cred);
      if (!id || (allow && allow.length && !allow.includes(b64uEnc(id)))) continue;
      out.push({ cipher: v, cred, id });
    }
  }
  return out;
}

// Nur bekannte, typgeprüfte und größenbegrenzte Felder der WebAuthn-Optionen übernehmen –
// die Seite kontrolliert sie vollständig.
const B64U = /^[A-Za-z0-9_-]*={0,2}$/;
function cleanOpts(kind, o) {
  const str = (v, max) => (typeof v === 'string' && v.length <= max ? v : undefined);
  const id = (v, max = 1024) => (typeof v === 'string' && v.length <= max && B64U.test(v) ? v : undefined);
  // passkey-page.js liefert Credential-IDs als base64url-Strings
  const creds = (l) => (Array.isArray(l) ? l.slice(0, 64).map((c) => id(c)).filter(Boolean) : undefined);
  const challenge = id(o.challenge, 2048);
  if (!challenge) return null;
  if (kind === 'get')
    return { challenge, rpId: str(o.rpId, 253), allowCredentials: creds(o.allowCredentials), userVerification: str(o.userVerification, 20) };
  const user = o.user || {};
  const rp = o.rp || {};
  return {
    challenge,
    rp: { id: str(rp.id, 253), name: str(rp.name, 256) },
    user: { id: id(user.id, 128), name: str(user.name, 256), displayName: str(user.displayName, 256) },
    pubKeyCredParams: Array.isArray(o.pubKeyCredParams)
      ? o.pubKeyCredParams.slice(0, 32).map((p) => ({ type: p && p.type, alg: p && p.alg })).filter((p) => typeof p.alg === 'number')
      : [],
    excludeCredentials: creds(o.excludeCredentials),
    credProps: o.credProps === true,
  };
}

async function pkBegin(m, sender) {
  if ((await settings()).passkeys === false || !(await aid())) return { fallback: true };
  let url;
  try {
    url = new URL(sender.url || sender.tab.url);
  } catch {
    return { fallback: true };
  }
  const local = url.hostname === 'localhost' || url.hostname === '127.0.0.1';
  if (url.protocol !== 'https:' && !local) return { fallback: true };
  const kind = m.kind === 'create' ? 'create' : 'get';
  const o = cleanOpts(kind, m.options && typeof m.options === 'object' ? m.options : {});
  if (!o) return { fallback: true };
  const rpId = String((kind === 'create' ? o.rp.id : o.rpId) || url.hostname).toLowerCase();
  await loadPsl();
  if (!rpIdOk(rpId, url.hostname)) return { error: 'SecurityError' };
  if (await getSession()) {
    if (kind === 'create') {
      if (!(o.pubKeyCredParams || []).some((p) => p.type === 'public-key' && p.alg === -7)) return { fallback: true };
      const ex = o.excludeCredentials || [];
      if (ex.length && (await passkeysFor(rpId, ex)).length) return { error: 'InvalidStateError' };
    } else if (!(await passkeysFor(rpId, o.allowCredentials)).length) return { fallback: true };
  }
  const reqId = crypto.randomUUID();
  // Höchstens eine offene Anfrage pro Tab: ältere verwerfen (verhindert Volllaufen des Speichers).
  const old = Object.entries(await S.get(null)).filter(([k, v]) => k.startsWith('pk:') && v && v.tabId === sender.tab.id);
  if (old.length) await S.remove(old.map(([k]) => k));
  await S.set({ ['pk:' + reqId]: { kind, rpId, origin: url.origin, tabId: sender.tab.id, tabUrl: url.href, options: o, ts: Date.now() } });
  return { reqId };
}

async function pkReq(m, sender) {
  const req = await sget('pk:' + m.reqId);
  if (!req || req.tabId !== sender.tab.id || Date.now() - req.ts > 180000) throw new Error('Anfrage abgelaufen');
  // Nur das erste iframe, das die Anfrage öffnet, darf sie bearbeiten.
  if (req.frameId === undefined) await S.set({ ['pk:' + m.reqId]: { ...req, frameId: sender.frameId } });
  else if (req.frameId !== sender.frameId) throw new Error('Nicht erlaubt');
  return req;
}

async function pkInfo(m, sender) {
  const req = await pkReq(m, sender);
  const base = { kind: req.kind, rpId: req.rpId };
  if (!(await getSession())) return { ...base, locked: true };
  if (req.kind === 'create') {
    const choices = (await matchesFor(req.tabUrl))
      .filter((v) => v.reprompt !== 1 && v.edit !== false && sameRpOnly(v, req.rpId))
      .map((v) => ({ id: v.id, name: v.name || '', sub: subtitle(v), has: !!(v.login.fido2Credentials || []).length }));
    return { ...base, userName: req.options.user.name || req.options.user.displayName || '', choices };
  }
  const choices = (await passkeysFor(req.rpId, req.options.allowCredentials)).map((e) => ({
    id: e.cipher.id + '|' + b64uEnc(e.id),
    name: e.cipher.name || '',
    sub: e.cred.userName || subtitle(e.cipher),
  }));
  return { ...base, choices };
}

// Ein vorhandener Passkey darf nur durch einen für dieselbe rpId ersetzt werden.
const sameRpOnly = (v, rpId) => (v.login.fido2Credentials || []).every((c) => c && c.rpId === rpId);

async function pkCreate(req, choice) {
  const o = req.options;
  const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']);
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', kp.privateKey));
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', kp.publicKey));
  const jwk = await crypto.subtle.exportKey('jwk', kp.publicKey);
  const guid = crypto.randomUUID();
  const id = guidBytes(guid);
  // COSE_Key: {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y}
  const cose = concat([0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 0x20], b64uDec(jwk.x), [0x22, 0x58, 0x20], b64uDec(jwk.y));
  // Flags: UP | UV | BE | BS | AT ; Zähler 0 ; AAGUID 0 ; Länge + ID ; öffentlicher Schlüssel
  const authData = concat(await sha256(utf8(req.rpId)), [0x5d], [0, 0, 0, 0], new Uint8Array(16), [0, id.length], id, cose);
  // CBOR: {"fmt": "none", "attStmt": {}, "authData": bytes}
  const attestationObject = concat(
    [0xa3, 0x63], utf8('fmt'), [0x64], utf8('none'), [0x67], utf8('attStmt'), [0xa0],
    [0x68], utf8('authData'), [0x58, authData.length], authData,
  );
  const clientData = utf8(JSON.stringify({ type: 'webauthn.create', challenge: o.challenge, origin: req.origin, crossOrigin: false }));
  const cred = {
    credentialId: guid,
    keyType: 'public-key',
    keyAlgorithm: 'ECDSA',
    keyCurve: 'P-256',
    keyValue: b64uEnc(pkcs8),
    rpId: req.rpId,
    userHandle: o.user.id || null,
    userName: o.user.name || null,
    counter: '0',
    rpName: (o.rp && o.rp.name) || null,
    userDisplayName: o.user.displayName || null,
    discoverable: 'true',
    creationDate: new Date().toISOString(),
  };
  if (choice && choice !== 'new') {
    const allowed = (await matchesFor(req.tabUrl)).some(
      (v) => v.id === choice && v.reprompt !== 1 && v.edit !== false && sameRpOnly(v, req.rpId),
    );
    if (!allowed) throw new Error('Eintrag passt nicht zu dieser Seite');
    const view = structuredClone(await getView(choice));
    view.login.removeFido2 = true; // ein Passkey pro Eintrag – der neue ersetzt einen vorhandenen
    view.login.newFido2Credentials = [cred];
    await saveCipher(view);
  } else {
    await saveCipher({
      type: 1,
      name: (o.rp && o.rp.name) || req.rpId,
      login: { username: o.user.name || null, uris: [{ uri: req.origin, match: null }], newFido2Credentials: [cred] },
    });
  }
  return {
    type: 'create',
    id: b64uEnc(id),
    clientDataJSON: b64uEnc(clientData),
    attestationObject: b64uEnc(attestationObject),
    authenticatorData: b64uEnc(authData),
    publicKey: b64uEnc(spki),
    credProps: !!o.credProps,
  };
}

async function pkGet(req, choice) {
  const list = await passkeysFor(req.rpId, req.options.allowCredentials);
  const e = list.find((x) => x.cipher.id + '|' + b64uEnc(x.id) === choice) || (choice ? null : list[0]);
  if (!e) throw new Error('Passkey nicht gefunden');
  const key = await crypto.subtle.importKey('pkcs8', b64uDec(e.cred.keyValue), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const authData = concat(await sha256(utf8(req.rpId)), [0x1d], [0, 0, 0, 0]); // UP | UV | BE | BS, Zähler 0
  const clientData = utf8(JSON.stringify({ type: 'webauthn.get', challenge: req.options.challenge, origin: req.origin, crossOrigin: false }));
  const raw = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, concat(authData, await sha256(clientData))));
  return {
    type: 'get',
    id: b64uEnc(e.id),
    clientDataJSON: b64uEnc(clientData),
    authenticatorData: b64uEnc(authData),
    signature: b64uEnc(derSig(raw)),
    userHandle: e.cred.userHandle || null,
  };
}

async function pkFinish(m, sender) {
  const req = await pkReq(m, sender);
  let result;
  if (m.action === 'fallback') result = { fallback: true };
  else if (m.action !== 'confirm') result = { error: 'NotAllowedError' };
  else {
    await needSession();
    await assertVisible(sender, 'passkey');
    result = { credential: req.kind === 'create' ? await pkCreate(req, m.choice) : await pkGet(req, m.choice) };
  }
  await S.set({ ['pkres:' + m.reqId]: { tabId: req.tabId, result } });
  await S.remove('pk:' + m.reqId);
  return {};
}

async function pkResult(m, sender) {
  const r = await sget('pkres:' + m.reqId);
  await S.remove('pkres:' + m.reqId);
  await S.remove('pk:' + m.reqId);
  if (!r || r.tabId !== sender.tab.id) return { error: 'NotAllowedError' };
  return r.result;
}
