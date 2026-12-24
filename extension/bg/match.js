'use strict';

// ---------- URL-Abgleich ----------

// Public Suffix List (extension/psl.txt, aus tools/gen-psl.js). Wird erst beim ersten Abgleich geladen
// und bleibt bis zum Entladen der Background-Page im Speicher.
let PSL = null;
let pslReady = null;
function loadPsl() {
  return (pslReady ??= fetch(browser.runtime.getURL('psl.txt'))
    .then((r) => r.text())
    .then((t) => {
      const rules = new Set();
      const wild = new Set();
      const except = new Set();
      for (const l of t.split('\n')) {
        if (!l || l.startsWith('//')) continue;
        if (l[0] === '!') except.add(l.slice(1));
        else if (l.startsWith('*.')) wild.add(l.slice(2));
        else rules.add(l);
      }
      PSL = { rules, wild, except };
    })
    .catch((e) => {
      pslReady = null;
      throw e;
    }));
}

// Öffentliches Suffix eines Hosts nach den PSL-Regeln (längste Regel gewinnt, Ausnahmen zuerst).
function publicSuffix(host) {
  if (!PSL) throw new Error('Suffixliste nicht geladen');
  const p = host.split('.');
  for (let i = 0; i < p.length; i++) {
    const cand = p.slice(i).join('.');
    if (PSL.except.has(cand)) return p.slice(i + 1).join('.');
    if (PSL.rules.has(cand) || (i + 1 < p.length && PSL.wild.has(p.slice(i + 1).join('.')))) return cand;
  }
  return p[p.length - 1]; // Standardregel "*"
}

const isIp = (host) => /^[\d.]+$/.test(host) || host.includes(':') || host.startsWith('[');

// Registrierbare Domain (eTLD+1). Hosts, die selbst ein öffentliches Suffix sind, bleiben unverändert.
function baseDomain(host) {
  host = host.replace(/\.$/, '');
  if (isIp(host) || !host.includes('.')) return host;
  const suf = publicSuffix(host);
  if (suf === host) return host;
  const p = host.split('.');
  return p.slice(-(suf.split('.').length + 1)).join('.');
}

function parseUrl(u) {
  try {
    return new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(u) ? u : 'http://' + u);
  } catch {
    return null;
  }
}

function matcher(tabUrl, eq, defaultMatch = 0) {
  const tab = parseUrl(tabUrl || '');
  if (!tab || !/^https?:$/.test(tab.protocol)) return () => false;
  const tb = baseDomain(tab.hostname);
  const domains = new Set([tb]);
  for (const g of eq || []) if (g.includes(tb)) g.forEach((d) => domains.add(d));
  return (v) => {
    if (v.type !== 1 || v.deletedDate || !v.login || !v.login.uris) return false;
    return v.login.uris.some((u) => {
      if (!u || !u.uri) return false;
      switch (u.match ?? defaultMatch) {
        case 5:
          return false;
        case 4:
          // Begrenzung gegen katastrophales Backtracking (ReDoS) bei langen URLs/Mustern.
          if (u.uri.length > 500 || tabUrl.length > 2048) return false;
          try {
            return new RegExp(u.uri, 'i').test(tabUrl);
          } catch {
            return false;
          }
        case 3:
          return u.uri === tabUrl;
        case 2:
          return tabUrl.startsWith(u.uri);
        case 1: {
          const p = parseUrl(u.uri);
          return !!p && p.host === tab.host;
        }
        default: {
          const p = parseUrl(u.uri);
          return !!p && /^https?:$/.test(p.protocol) && domains.has(baseDomain(p.hostname));
        }
      }
    });
  };
}

const byName = (a, b) => (b.favorite ? 1 : 0) - (a.favorite ? 1 : 0) || String(a.name).localeCompare(String(b.name));

async function matchesFor(url) {
  await loadPsl();
  const m = matcher(url, await aget('eq'), (await settings()).defaultMatch);
  return (await getViews()).ciphers.filter(m).sort(byName);
}

// ---------- Gemerkter Login pro Host ----------
// Zuordnung Host → Eintrag, lokal und mit dem Benutzerschlüssel verschlüsselt (Hostnamen verraten den Verlauf).

function hostOf(url) {
  try {
    const u = new URL(url);
    return /^https?:$/.test(u.protocol) ? u.host.toLowerCase() : null;
  } catch {
    return null;
  }
}

async function hostMap() {
  const blob = await aget('hosts');
  const session = await getSession();
  if (!blob || !session) return {};
  try {
    return JSON.parse((await core()).text_decrypt(JSON.parse(session).user, blob));
  } catch {
    return {};
  }
}

async function saveHostMap(map) {
  if (!Object.keys(map).length) return adel('hosts');
  const c = await core();
  await aset({ hosts: c.text_encrypt(JSON.parse(await needSession()).user, JSON.stringify(map)) });
}

async function rememberHost(url, id) {
  const host = hostOf(url);
  if (!host || !(await settings()).rememberHost) return;
  if (!(await matchesFor(url)).some((v) => v.id === id)) return;
  const map = await hostMap();
  if (map[host] === id) return;
  map[host] = id;
  await saveHostMap(map);
}

// Vorschläge für eine Seite: der gemerkte Login allein, die übrigen Treffer als „weitere“.
async function suggestionsFor(url) {
  const all = await matchesFor(url);
  const host = hostOf(url);
  if (host && all.length > 1 && (await settings()).rememberHost) {
    const id = (await hostMap())[host];
    const hit = all.find((v) => v.id === id);
    if (hit) return { list: [hit], others: all.filter((v) => v !== hit), remembered: id };
  }
  return { list: all, others: [], remembered: null };
}

function subtitle(v) {
  if (v.type === 1) return (v.login && v.login.username) || '';
  if (v.type === 3) {
    const n = (v.card && v.card.number) || '';
    return [v.card && v.card.brand, n && '•••• ' + n.slice(-4)].filter(Boolean).join(' ');
  }
  if (v.type === 4) return [v.identity && v.identity.firstName, v.identity && v.identity.lastName].filter(Boolean).join(' ');
  if (v.type === 5) return (v.sshKey && v.sshKey.keyFingerprint) || '';
  return '';
}

function slim(v) {
  return {
    id: v.id,
    type: v.type,
    name: v.name || '(ohne Namen)',
    sub: subtitle(v),
    fav: !!v.favorite,
    folderId: v.folderId || null,
    orgId: v.organizationId || null,
    deleted: !!v.deletedDate,
    reprompt: v.reprompt === 1,
    totp: !!(v.login && v.login.totp),
    user: !!(v.login && v.login.username),
    pass: !!(v.login && v.login.password),
    err: !!v.decryptError,
  };
}
