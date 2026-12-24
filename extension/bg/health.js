'use strict';

// ---------- Passwort-Check ----------

const COMMON_WORDS = (
  'passwort password kennwort geheim qwertz qwerty asdfgh asdf yxcvbn zxcvbn hallo hello willkommen welcome sommer winter ' +
  'herbst frühling summer spring schatz iloveyou letmein dragon monkey football fussball baseball admin master login test ' +
  'berlin hamburg münchen deutschland sunshine princess computer internet'
).split(' ');

// Grobe Schätzung in Bit statt Punkteschema: übliche Wörter, Jahreszahlen, Folgen (abc, 321) und Wiederholungen
// zählen fast nichts, alles Übrige wie zufällig aus den vorkommenden Zeichenarten gewählt.
function weakPassword(pw) {
  const pools = [[/[a-z]/, 26], [/[A-Z]/, 26], [/[0-9]/, 10], [/[!-/:-@[-`{-~ ]/, 33], [/[^ -~]/, 50]];
  const per = Math.log2(pools.reduce((n, [re, size]) => n + (re.test(pw) ? size : 0), 0) || 1);
  const bits = Array(pw.length).fill(per);
  for (let i = 1; i < pw.length; i++) if (Math.abs(pw.charCodeAt(i) - pw.charCodeAt(i - 1)) <= 1) bits[i] = 1;
  const cheap = (at, len, total) => bits.fill(total / len, at, at + len);
  for (const y of pw.matchAll(/(19|20)\d\d/g)) cheap(y.index, 4, 7);
  const lower = pw.toLowerCase();
  const leet = lower.replace(/[@4]/g, 'a').replace(/0/g, 'o').replace(/[$5]/g, 's').replace(/[1!]/g, 'i').replace(/3/g, 'e');
  for (const w of COMMON_WORDS) {
    for (const s of [lower, leet]) for (let i = s.indexOf(w); i >= 0; i = s.indexOf(w, i + 1)) cheap(i, w.length, 8);
  }
  return bits.reduce((a, b) => a + b, 0) < 55;
}

const loginsWithPassword = async () =>
  (await getViews()).ciphers.filter((v) => v.type === 1 && !v.deletedDate && v.login && v.login.password);

const byPassword = (list) => {
  const m = new Map();
  for (const v of list) m.set(v.login.password, [...(m.get(v.login.password) || []), v.id]);
  return m;
};

async function health() {
  const list = await loginsWithPassword();
  return {
    checked: list.length,
    weak: list.filter((v) => weakPassword(v.login.password)).map((v) => v.id),
    reused: [...byPassword(list).values()].filter((ids) => ids.length > 1),
  };
}

// „Have I Been Pwned“: Der Dienst erhält nur die ersten fünf Zeichen des SHA-1-Hashs und liefert alle passenden
// Hash-Enden (mit Auffüllung, Anzahl 0); verglichen wird hier. Läuft nur auf ausdrücklichen Wunsch.
async function healthLeaks() {
  const todo = [...byPassword(await loginsWithPassword())];
  const leaked = {};
  const worker = async () => {
    for (let job; (job = todo.pop()); ) {
      const [pw, ids] = job;
      const hash = [...new Uint8Array(await crypto.subtle.digest('SHA-1', new TextEncoder().encode(pw)))]
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('')
        .toUpperCase();
      const res = await fetch('https://api.pwnedpasswords.com/range/' + hash.slice(0, 5), {
        headers: { 'Add-Padding': 'true' },
        credentials: 'omit',
        referrerPolicy: 'no-referrer',
      }).catch(() => null);
      if (!res || !res.ok) {
        todo.length = 0;
        throw new Error('Der Dienst „Have I Been Pwned“ ist nicht erreichbar');
      }
      const line = (await res.text()).split(/\r?\n/).find((l) => l.startsWith(hash.slice(5) + ':'));
      const count = line ? Number(line.split(':')[1]) : 0;
      if (count > 0) for (const id of ids) leaked[id] = count;
    }
  };
  await Promise.all(Array.from({ length: 6 }, worker));
  return { leaked };
}
