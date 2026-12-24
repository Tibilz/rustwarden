'use strict';

// ---------- Export / Import (unverschlüsseltes Bitwarden-JSON) ----------

async function exportVault() {
  const v = await getViews();
  const items = v.ciphers
    .filter((c) => !c.organizationId && !c.deletedDate && !c.decryptError)
    .map((c) => ({
      id: c.id,
      organizationId: null,
      folderId: c.folderId || null,
      type: c.type,
      reprompt: c.reprompt || 0,
      name: c.name,
      notes: c.notes || null,
      favorite: !!c.favorite,
      fields: c.fields || [],
      login: c.login
        ? { ...c.login, uris: (c.login.uris || []).map((u) => ({ match: u.match ?? null, uri: u.uri })) }
        : undefined,
      card: c.card || undefined,
      identity: c.identity || undefined,
      secureNote: c.secureNote || undefined,
      sshKey: c.sshKey || undefined,
      passwordHistory: c.passwordHistory || null,
      revisionDate: c.revisionDate,
      creationDate: c.creationDate,
      deletedDate: null,
      collectionIds: null,
    }));
  return { json: JSON.stringify({ encrypted: false, folders: v.folders, items }, null, 2), count: items.length };
}

async function importVault(m) {
  const acc = await aid();
  let d;
  try {
    d = JSON.parse(m.json);
  } catch {
    throw new Error('Datei ist kein gültiges JSON');
  }
  if (d.encrypted) throw new Error('Verschlüsselte Exporte werden nicht unterstützt');
  if (!Array.isArray(d.items)) throw new Error('Kein Bitwarden-JSON-Export (items fehlt)');
  const c = await core();
  const session = await needSession(acc);
  const folders = Array.isArray(d.folders) ? d.folders.filter((f) => f && f.name) : [];
  const folderIndex = new Map(folders.map((f, i) => [f.id, i]));
  const ciphers = [];
  const folderRelationships = [];
  const userId = ((await aget('profile', acc)) || {}).id;
  const ownKeys = await itemKeysSupported(acc);
  for (const it of d.items) {
    if (!it || ![1, 2, 3, 4, 5].includes(it.type)) continue;
    const view = { ...it, id: undefined, organizationId: null, folderId: null, collectionIds: null, name: it.name || '(ohne Namen)' };
    if (view.login && Array.isArray(view.login.fido2Credentials)) {
      view.login = { ...view.login, newFido2Credentials: view.login.fido2Credentials }; // Passkeys mit importieren
    }
    ciphers.push({ ...JSON.parse(c.encrypt_cipher(session, JSON.stringify(view), JSON.stringify(ownKeys ? freshKey(c, session) : null))), encryptedFor: userId });
    if (folderIndex.has(it.folderId)) folderRelationships.push({ key: ciphers.length - 1, value: folderIndex.get(it.folderId) });
  }
  if (!ciphers.length) throw new Error('Keine importierbaren Einträge gefunden');
  await api('/ciphers/import', 'POST', {
    ciphers,
    folders: folders.map((f) => ({ name: c.encrypt_text(session, f.name) })),
    folderRelationships,
  }, acc);
  await sync(acc);
  return { count: ciphers.length };
}
