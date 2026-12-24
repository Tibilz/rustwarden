'use strict';

// ---------- Anhänge ----------

async function fetchBytes(url) {
  const acc = await needAccount();
  const base = acc.server.region === 'self' ? serverBase(acc.server) : urls(acc.server).api;
  const u = new URL(url, base + '/');
  const get = async (target) => {
    const r = await fetch(target);
    if (!r.ok) throw new Error(`Download fehlgeschlagen (HTTP ${r.status})`);
    return new Uint8Array(await r.arrayBuffer());
  };
  try {
    return await get(u.href);
  } catch (e) {
    // Vaultwarden liefert Links mit seiner konfigurierten DOMAIN – die muss nicht zur genutzten Adresse passen.
    const b = new URL(base);
    if (acc.server.region !== 'self' || u.origin === b.origin) throw e;
    u.protocol = b.protocol;
    u.host = b.host;
    return get(u.href);
  }
}

async function uploadBlob(r, path, data, name, id) {
  if (r.fileUploadType === 1 && r.url) {
    const res = await fetch(r.url, { method: 'PUT', headers: { 'x-ms-blob-type': 'BlockBlob' }, body: data });
    if (!res.ok) throw new Error(`Upload fehlgeschlagen (HTTP ${res.status})`);
    return;
  }
  const fd = new FormData();
  fd.append('data', new Blob([data], { type: 'application/octet-stream' }), name);
  await api(path, 'POST', fd, id);
}

async function attGet(m) {
  const c = await core();
  const session = await needSession();
  const enc = await rawCipher(m.id);
  const att = (enc.attachments || []).find((a) => a.id === m.attId);
  if (!att) throw new Error('Anhang nicht gefunden');
  const ck = c.cipher_key(session, JSON.stringify(enc));
  const key = att.key ? c.key_decrypt(ck, att.key) : ck;
  const info = await api(`/ciphers/${m.id}/attachment/${m.attId}`).catch(() => null);
  const data = await fetchBytes((info && info.url) || att.url);
  return { name: c.text_decrypt(ck, att.fileName), b64: toB64(c.buf_decrypt(key, data)) };
}

async function attAdd(m) {
  const acc = await aid();
  const c = await core();
  const session = await needSession(acc);
  const ck = c.cipher_key(session, JSON.stringify(await rawCipher(m.id, acc)));
  const raw = c.random_b64(64);
  const data = c.buf_encrypt(raw, fromB64(m.b64));
  const fileName = c.text_encrypt(ck, m.name);
  const r = await api(`/ciphers/${m.id}/attachment/v2`, 'POST', {
    key: c.key_encrypt(ck, raw),
    fileName,
    fileSize: data.length,
    adminRequest: false,
  }, acc);
  await uploadBlob(r, `/ciphers/${m.id}/attachment/${r.attachmentId}`, data, fileName, acc);
  const fresh = await api('/ciphers/' + m.id, 'GET', undefined, acc);
  await patchVault((v) => upsert(v, fresh), acc);
  return {};
}

async function attDel(m) {
  const acc = await aid();
  await api(`/ciphers/${m.id}/attachment/${m.attId}`, 'DELETE', undefined, acc);
  await patchVault((v) => {
    const c = v.ciphers.find((x) => x.id === m.id);
    if (c) c.attachments = (c.attachments || []).filter((a) => a.id !== m.attId);
  }, acc);
  return {};
}

// ---------- Send ----------

function sendUrl(server, accessId, key) {
  if (server.region === 'self') return `${serverBase(server)}/#/send/${accessId}/${key}`;
  if (server.region === 'eu') return `https://vault.bitwarden.eu/#/send/${accessId}/${key}`;
  return `https://send.bitwarden.com/#${accessId}/${key}`;
}

async function sendsList() {
  const c = await core();
  const uk = JSON.parse(await needSession()).user;
  const acc = await needAccount();
  const sends = ((await rawVault()).sends || []).map((s) => {
    try {
      const seed = c.key_decrypt(uk, s.key);
      const k = c.send_key(seed);
      return {
        id: s.id,
        type: s.type,
        name: c.text_decrypt(k, s.name),
        text: s.text && s.text.text ? c.text_decrypt(k, s.text.text) : null,
        fileName: s.file && s.file.fileName ? c.text_decrypt(k, s.file.fileName) : null,
        deletionDate: s.deletionDate,
        accessCount: s.accessCount || 0,
        maxAccessCount: s.maxAccessCount || null,
        url: sendUrl(acc.server, s.accessId, b64url(seed)),
      };
    } catch {
      return { id: s.id, type: s.type, name: '[Nicht entschlüsselbar]', deletionDate: s.deletionDate };
    }
  });
  return { sends };
}

async function sendSave(m) {
  const id = await aid();
  const c = await core();
  const uk = JSON.parse(await needSession(id)).user;
  if (!m.name) throw new Error('Name fehlt');
  const seed = c.random_b64(16);
  const k = c.send_key(seed);
  const body = {
    type: m.file ? 1 : 0,
    authType: 2, // ohne Passwort/E-Mail-Prüfung; von aktuellen Servern verlangt
    key: c.key_encrypt(uk, seed),
    name: c.text_encrypt(k, m.name),
    notes: null,
    password: null,
    disabled: false,
    hideEmail: false,
    maxAccessCount: m.maxAccess || null,
    expirationDate: null,
    deletionDate: new Date(Date.now() + (m.days || 7) * 86400000).toISOString(),
  };
  let saved;
  if (m.file) {
    const data = c.buf_encrypt(k, fromB64(m.file.b64));
    const fileName = c.text_encrypt(k, m.file.name);
    body.file = { fileName };
    body.fileLength = data.length;
    const r = await api('/sends/file/v2', 'POST', body, id);
    saved = r.sendResponse;
    await uploadBlob(r, `/sends/${saved.id}/file/${saved.file.id}`, data, fileName, id);
  } else {
    if (!m.text) throw new Error('Text fehlt');
    body.text = { text: c.text_encrypt(k, m.text), hidden: !!m.hidden };
    saved = await api('/sends', 'POST', body, id);
  }
  await patchVault((v) => (v.sends = [...(v.sends || []), saved]), id);
  const acc = await needAccount(id);
  return { url: sendUrl(acc.server, saved.accessId, b64url(seed)) };
}

async function sendDelete(m) {
  const acc = await aid();
  await api('/sends/' + m.id, 'DELETE', undefined, acc);
  await patchVault((v) => (v.sends = (v.sends || []).filter((s) => s.id !== m.id)), acc);
  return {};
}
