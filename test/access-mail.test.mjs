// access-mail (src/mail/*) und der Mail-Weg über das delegierte Dienstkonto (S112 „Ein Mail-Weg für Sessions und
// Agenten“): Entwürfe in einem frei wählbaren Postfach der Domain, Antwort in einen Verlauf, Anhänge; Senden ist nicht
// erreichbar. Ohne Netz: Google ist eine Attrappe, der Dienstkonto-Schlüssel ein frisch erzeugter Test-Schlüssel.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { generateKeyPairSync } from 'node:crypto';
import { tmpDir } from './helpers/tmpdir.mjs';
import { run as runMail, USAGE as MAIL_USAGE } from '../src/mail/cli.js';
import { run as runRead } from '../src/read/cli.js';
import { validateConfig, resolveMailbox } from '../src/read/accounts.js';

const A = 'https://www.googleapis.com/auth/';
const COMPOSE = `${A}gmail.compose`;
const READONLY = `${A}gmail.readonly`;
const DOM = 'example.org';
const KONFIG = {
  accounts: { owner: { email: `owner@${DOM}`, token: 'token-read-owner.json' } },
  filesAccount: 'owner',
  gmailBlockedLabel: 'agent-no-read',
  mailDelegation: { key: 'sa-mail-test.json', domains: [DOM] },
};
const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const SA = { type: 'service_account', client_email: 'mail-test@p.iam.gserviceaccount.com', private_key: privateKey.export({ type: 'pkcs8', format: 'pem' }) };

const claimsOf = (assertion) => JSON.parse(Buffer.from(String(assertion).split('.')[1], 'base64url').toString('utf8'));

/** Google-Attrappe: Token-Endpunkt (Dienstkonto, JWT), Gmail profile/labels/messages/drafts. Echte Postfächer: boxes. */
function google({ boxes = [`sascha@${DOM}`, `hello@${DOM}`, `mail@${DOM}`, `warehouse@${DOM}`], mails = {} } = {}) {
  const log = [];
  const tokens = new Map();
  const f = async (url, init = {}) => {
    const u = new URL(url);
    const method = init.method ?? 'GET';
    log.push({ method, url: String(url), host: u.host, path: decodeURIComponent(u.pathname), q: Object.fromEntries(u.searchParams), body: init.body });
    const ok = (body, status = 200) => ({ ok: status < 400, status, json: async () => body });
    if (u.host === 'oauth2.googleapis.com') {
      const c = claimsOf(new URLSearchParams(String(init.body)).get('assertion'));
      if (!boxes.includes(c.sub)) return ok({ error: 'invalid_grant', error_description: 'Invalid email or User ID' }, 400);
      const at = `AT-${tokens.size + 1}`;
      tokens.set(at, { sub: c.sub, scope: c.scope });
      return ok({ access_token: at, expires_in: 3600, scope: c.scope, token_type: 'Bearer' });
    }
    const who = tokens.get(String(init.headers?.Authorization ?? '').replace('Bearer ', ''));
    if (!who) return ok({ error: { message: 'unauthenticated' } }, 401);
    if (u.host !== 'gmail.googleapis.com') return ok({ error: { message: 'unerwartet' } }, 500);
    const [box, ...rest] = decodeURIComponent(u.pathname).split('/').slice(4);
    if (box !== who.sub) return ok({ error: { message: 'Delegation denied' } }, 403);
    const p = rest.join('/');
    if (method === 'GET') {
      if (p === 'profile') return ok({ emailAddress: who.sub });
      if (!who.scope.includes('gmail.readonly')) return ok({ error: { message: 'Request had insufficient authentication scopes.' } }, 403);
      if (p === 'labels') return ok({ labels: [{ id: 'INBOX', name: 'INBOX' }, { id: 'Label_S', name: 'agent-no-read' }] });
      if (p === 'messages') return ok({ messages: Object.keys(mails).map((id) => ({ id, threadId: `t-${id}` })) });
      const m = /^messages\/([^/]+)$/.exec(p);
      if (m && mails[m[1]]) {
        const x = mails[m[1]];
        return ok({ id: m[1], threadId: `t-${m[1]}`, labelIds: x.labels, payload: { headers: Object.entries(x.headers).map(([name, value]) => ({ name, value })) } });
      }
      return ok({ error: { message: 'not found' } }, 404);
    }
    if (method === 'POST' && p === 'drafts') {
      if (!who.scope.includes('gmail.compose')) return ok({ error: { message: 'insufficient scopes' } }, 403);
      return ok({ id: 'r-123', message: { id: 'm-new', threadId: JSON.parse(init.body).message.threadId ?? 't-new' } });
    }
    return ok({ error: { message: `nicht in der Attrappe: ${method} ${p}` } }, 405);
  };
  f.log = log;
  return f;
}

function setup(t, konfig = KONFIG) {
  const dir = tmpDir('access-mail-', t);
  const ablage = path.join(dir, 'ablage');
  fs.mkdirSync(ablage);
  fs.writeFileSync(path.join(dir, 'sa-mail-test.json'), JSON.stringify(SA), { mode: 0o600 });
  const cfg = path.join(dir, 'read.json');
  fs.writeFileSync(cfg, JSON.stringify({ downloadDirs: [ablage], ...konfig }));
  return { dir, ablage, env: { ...process.env, GOOGLE_CONFIG_DIR: dir, ACCESS_READ_CONFIG: cfg } };
}

async function call(run, argv, deps) {
  let out = ''; let err = '';
  const code = await run(argv, { ...deps, stdout: { write: (s) => { out += s; } }, stderr: { write: (s) => { err += s; } } });
  return { code, out, err, json: code === 0 ? JSON.parse(out) : null };
}
const draftCalls = (f) => f.log.filter((c) => c.method !== 'GET' && c.host === 'gmail.googleapis.com');
const rawOf = (c) => Buffer.from(JSON.parse(c.body).message.raw, 'base64url').toString('utf8');
const scopesAngefragt = (f) => f.log.filter((c) => c.host === 'oauth2.googleapis.com').map((c) => {
  const k = claimsOf(new URLSearchParams(String(c.body)).get('assertion'));
  return [k.sub, k.scope];
});

// ---------------------------------------------------------------------------------------------------------------
// Konfiguration und Postfach-Auflösung
// ---------------------------------------------------------------------------------------------------------------
test('mailDelegation: Schlüssel nur als Dateiname, Domains Pflicht; unbekannte Felder abgelehnt', () => {
  assert.ok(validateConfig(KONFIG).mailDelegation);
  for (const md of [{ key: '../x.json', domains: [DOM] }, { key: 'token.json', domains: [DOM] }, { key: 'sa.json', domains: [] },
    { key: 'sa.json', domains: ['nicht domain'] }, { key: 'sa.json', domains: [DOM], extra: 1 }]) {
    assert.throws(() => validateConfig({ ...KONFIG, mailDelegation: md }), /mailDelegation/);
  }
});

test('resolveMailbox: Kurzname, Adresse und Konto-Name der Domain → delegiert; fremde Domain abgelehnt', () => {
  const c = validateConfig(KONFIG);
  assert.deepEqual([resolveMailbox(c, 'hello').email, resolveMailbox(c, 'Warehouse@Example.org').email, resolveMailbox(c, 'owner').email],
    [`hello@${DOM}`, `warehouse@${DOM}`, `owner@${DOM}`]);
  assert.equal(resolveMailbox(c, 'hello').kind, 'delegated');
  assert.equal(resolveMailbox(c, 'hello').file, 'sa-mail-test.json');
  assert.throws(() => resolveMailbox(c, 'kunde@fremd.example'), /nicht in der Domain/);
  assert.throws(() => resolveMailbox(c, 'a b'), /ungültig/);
});

// ---------------------------------------------------------------------------------------------------------------
// access-read mail über die Delegierung
// ---------------------------------------------------------------------------------------------------------------
test('access-read mail <postfach> liest über das Dienstkonto, angefragt nur gmail.readonly; Drive bleibt beim Konto', async (t) => {
  const { env } = setup(t);
  const f = google({ mails: { aa11bb22: { labels: ['INBOX'], headers: { From: 'a@b.example', Subject: 'Hallo' } } } });
  const r = await call(runRead, ['mail', 'hello', 'search', 'newer_than:7d'], { fetchImpl: f, env });
  assert.equal(r.code, 0, r.err);
  assert.equal(r.json.konto, `hello@${DOM}`);
  assert.equal(r.json.anzahl, 1);
  assert.deepEqual([...new Set(scopesAngefragt(f).map((x) => x[1]))], [READONLY]);
  assert.ok(f.log.every((c) => c.method === 'GET' || c.host === 'oauth2.googleapis.com'));
});

// ---------------------------------------------------------------------------------------------------------------
// access-mail draft
// ---------------------------------------------------------------------------------------------------------------
test('draft: Entwurf im gewählten Postfach, nur gmail.compose, Text als text/plain, Ausgabe nennt „nicht gesendet“', async (t) => {
  const { env } = setup(t);
  const f = google();
  const r = await call(runMail, ['draft', '--from', 'hello', '--to', 'kunde@kunde.example', '--subject', 'Ihre Bestellung', '--body', 'Hallo,\nanbei.'], { fetchImpl: f, env });
  assert.equal(r.code, 0, r.err);
  assert.equal(r.json.postfach, `hello@${DOM}`);
  assert.equal(r.json.entwurfId, 'r-123');
  assert.match(r.json.hinweis, /nicht gesendet/i);
  assert.deepEqual([...new Set(scopesAngefragt(f).map((x) => x.join(' ')))], [`hello@${DOM} ${COMPOSE}`]);
  const d = draftCalls(f);
  assert.equal(d.length, 1);
  assert.equal(d[0].path, `/gmail/v1/users/hello@${DOM}/drafts`);
  const raw = rawOf(d[0]);
  assert.match(raw, /^To: kunde@kunde\.example\r\n/m);
  assert.match(raw, /Content-Type: text\/plain; charset="UTF-8"/);
  assert.match(Buffer.from(raw.split('\r\n\r\n')[1].replace(/\r\n/g, ''), 'base64').toString('utf8'), /Hallo,\nanbei\./);
});

test('draft --from außerhalb der Domain oder unbekanntes echtes Konto: nichts angelegt', async (t) => {
  const { env } = setup(t);
  const f = google();
  const r = await call(runMail, ['draft', '--from', 'jemand@fremd.example', '--to', 'x@y.example', '--subject', 's', '--body', 'b'], { fetchImpl: f, env });
  assert.equal(r.code, 1);
  assert.equal(f.log.length, 0, 'kein Netzzugriff');
  const g = google();
  const s = await call(runMail, ['draft', '--from', 'belege', '--to', 'x@y.example', '--subject', 's', '--body', 'b'], { fetchImpl: g, env });
  assert.equal(s.code, 1);
  assert.match(s.err, /kein eigenes Postfach|Alias|invalid_grant/);
  assert.equal(draftCalls(g).length, 0);
});

test('draft --reply-to: Verlauf, In-Reply-To/References, Empfänger aus Reply-To, Betreff „Re: …“', async (t) => {
  const { env } = setup(t);
  const f = google({ mails: { abc123def: { labels: ['INBOX'], headers: { From: 'Kunde <k@kunde.example>', 'Reply-To': 'service@kunde.example', Subject: 'Frage zur Lieferung', 'Message-ID': '<orig@kunde.example>', References: '<alt@kunde.example>' } } } });
  const r = await call(runMail, ['draft', '--from', 'mail', '--reply-to', 'abc123def', '--body', 'Danke!'], { fetchImpl: f, env });
  assert.equal(r.code, 0, r.err);
  const d = draftCalls(f);
  assert.equal(d.length, 1);
  assert.equal(JSON.parse(d[0].body).message.threadId, 't-abc123def');
  const raw = rawOf(d[0]);
  assert.match(raw, /^To: service@kunde\.example\r\n/m);
  assert.match(raw, /In-Reply-To: <orig@kunde\.example>/);
  assert.match(raw, /References: <alt@kunde\.example> <orig@kunde\.example>/);
  assert.match(raw, /Subject: Re: Frage zur Lieferung/);
  assert.deepEqual([...new Set(scopesAngefragt(f).map((x) => x[1]))].sort(), [COMPOSE, READONLY].sort());
});

test('draft --reply-to auf eine Sicherheitsmail: gesperrt, kein Entwurf', async (t) => {
  const { env } = setup(t);
  const f = google({ mails: { def456abc: { labels: ['INBOX', 'Label_S'], headers: { From: 'noreply@bank.example', Subject: 'Ihr Code', 'Message-ID': '<c@bank.example>' } } } });
  const r = await call(runMail, ['draft', '--from', 'mail', '--reply-to', 'def456abc', '--body', 'x'], { fetchImpl: f, env });
  assert.equal(r.code, 1);
  assert.match(r.err, /Sicherheitsmail/);
  assert.equal(draftCalls(f).length, 0);
});

test('draft --attach und --body-file nur aus den Ablage-Ordnern; Anhang als multipart/mixed', async (t) => {
  const { env, ablage, dir } = setup(t);
  fs.writeFileSync(path.join(ablage, 'text.html'), '<p>Hallo</p>');
  fs.writeFileSync(path.join(ablage, 'Rechnung März.pdf'), Buffer.from('%PDF-1.4 test'));
  const f = google();
  const r = await call(runMail, ['draft', '--from', 'sascha', '--to', 'a@b.example', '--subject', 'Rechnung', '--body-file', path.join(ablage, 'text.html'), '--html',
    '--attach', path.join(ablage, 'Rechnung März.pdf')], { fetchImpl: f, env });
  assert.equal(r.code, 0, r.err);
  const raw = rawOf(draftCalls(f)[0]);
  assert.match(raw, /Content-Type: multipart\/mixed; boundary="/);
  assert.match(raw, /Content-Type: text\/html; charset="UTF-8"/);
  assert.match(raw, /filename\*=UTF-8''Rechnung%20M%C3%A4rz\.pdf/);
  assert.deepEqual(r.json.anhaenge, [{ datei: 'Rechnung März.pdf', bytes: 13 }]);
  // Schlüsseldatei liegt außerhalb der Ablage: weder als Anhang noch als Text
  const g = google();
  for (const args of [['--attach', path.join(dir, 'sa-mail-test.json'), '--body', 'x'], ['--body-file', path.join(dir, 'sa-mail-test.json')]]) {
    const s = await call(runMail, ['draft', '--from', 'sascha', '--to', 'a@b.example', '--subject', 's', ...args], { fetchImpl: g, env });
    assert.equal(s.code, 1, args.join(' '));
    assert.match(s.err, /Ablage-Ordner|downloadDirs/);
  }
  assert.equal(g.log.length, 0, 'geprüft vor jedem Netzzugriff');
});

test('draft: Zeilenumbruch in Empfänger oder Betreff abgelehnt (keine fremden Kopfzeilen)', async (t) => {
  const { env } = setup(t);
  const f = google();
  for (const a of [['--to', 'a@b.example\r\nBcc: x@y.example', '--subject', 's'], ['--to', 'a@b.example', '--subject', 's\nBcc: x@y.example']]) {
    const r = await call(runMail, ['draft', '--from', 'hello', ...a, '--body', 'b'], { fetchImpl: f, env });
    assert.notEqual(r.code, 0);
  }
  assert.equal(draftCalls(f).length, 0);
});

// ---------------------------------------------------------------------------------------------------------------
// Pflichttest: Sendepfade sind nicht erreichbar
// ---------------------------------------------------------------------------------------------------------------
test('Senden ist nicht erreichbar: kein Unterbefehl, keine Option, keine Anfrage führt zu einem Versand-Endpunkt', async (t) => {
  const { env, ablage } = setup(t);
  fs.writeFileSync(path.join(ablage, 'b.txt'), 'x');
  const f = google({ mails: { abc123def: { labels: ['INBOX'], headers: { From: 'k@k.example', Subject: 'S', 'Message-ID': '<o@k.example>' } } } });
  const versuche = [
    ['send', '--from', 'hello', '--to', 'a@b.example', '--subject', 's', '--body', 'b'],
    ['draft', '--send', '--from', 'hello', '--to', 'a@b.example', '--subject', 's', '--body', 'b'],
    ['draft', '--from', 'hello', '--to', 'a@b.example', '--subject', 's', '--body', 'b', '--now'],
    ['drafts/send', '--from', 'hello'],
    ['draft', '--from', 'hello/drafts/send', '--to', 'a@b.example', '--subject', 's', '--body', 'b'],
    ['draft', '--from', 'hello%2Fsend', '--to', 'a@b.example', '--subject', 's', '--body', 'b'],
    ['draft', '--from', 'me', '--to', 'a@b.example', '--subject', 's', '--body', 'b'],
    ['draft', '--from', 'hello', '--reply-to', '../send', '--body', 'b'],
    ['draft', '--from', 'hello', '--reply-to', 'abc123def/send', '--body', 'b'],
    ['update', 'r-123', '--send'],
    ['draft', '--from', 'hello', '--to', 'a@b.example', '--subject', 's', '--body-file', path.join(ablage, 'b.txt')],
    ['draft', '--from', 'hello', '--reply-to', 'abc123def', '--body', 'b'],
  ];
  for (const v of versuche) await call(runMail, v, { fetchImpl: f, env });
  for (const c of f.log) {
    assert.ok(!/\/send\b|sendas|%2fsend/i.test(c.url), `Versand-URL erreicht: ${c.method} ${c.url}`);
    if (c.host === 'gmail.googleapis.com' && c.method !== 'GET') {
      assert.equal(c.method, 'POST', c.url);
      assert.match(c.path, /^\/gmail\/v1\/users\/[^/]+@example\.org\/drafts$/, 'nur drafts.create');
    }
  }
  assert.equal(draftCalls(f).length, 2, 'nur die zwei gültigen Entwürfe');
  assert.doesNotMatch(MAIL_USAGE, /\bsend\b/i);
});

test('access-mail kennt im Code nur drafts.create über createCheckedDraft (kein gmailPost, kein PUT/DELETE, kein Senden)', () => {
  const ROOT = path.resolve(import.meta.dirname, '..');
  const dateien = [...fs.readdirSync(path.join(ROOT, 'src/mail')).map((f) => `src/mail/${f}`), 'bin/access-mail.mjs'];
  for (const d of dateien) {
    const src = fs.readFileSync(path.join(ROOT, d), 'utf8');
    for (const m of ['PUT', 'PATCH', 'DELETE']) assert.ok(!new RegExp(`['"\`]${m}['"\`]`).test(src), `${d}: ${m}`);
    const imp = [...src.matchAll(/import\s*\{([^}]*)\}\s*from\s*'([^']+)'/g)].flatMap((m) => m[1].split(',').map((x) => x.trim().split(/\s+as\s+/)[0]));
    for (const w of ['gmailPost', 'createDraft', 'readPortalCodeMails']) assert.ok(!imp.includes(w), `${d}: importiert ${w}`);
    assert.ok(!/fetchImpl\(|globalThis\.fetch\(|\bfetch\(/.test(src.replace(/\/\/.*$/gm, '')), `${d}: eigener Netzaufruf`);
  }
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.bin['access-mail'], 'bin/access-mail.mjs');
});

test('Codex S112 #4: Anzeigename mit Komma in Anführungszeichen bleibt eine Adresse', async () => {
  const { addressList } = await import('../src/mail/draft.js');
  assert.deepEqual(addressList('"Doe, Jane" <jane@example.org>, b@example.org', 'to'), ['"Doe, Jane" <jane@example.org>', 'b@example.org']);
  assert.throws(() => addressList('"offen <a@b.example>', 'to'), /keine Adresse/);
});

test('resolveMailbox: Konto mit eigenem Token außerhalb der Delegierungs-Domain behält seinen Zugang', () => {
  const c = validateConfig({ ...KONFIG, accounts: { ...KONFIG.accounts, privat: { email: 'p@other.example', token: 'token-read-p.json' } } });
  const a = resolveMailbox(c, 'privat');
  assert.deepEqual([a.kind, a.file], ['token', 'token-read-p.json']);
  assert.throws(() => resolveMailbox(c, 'x@other.example'), /nicht in der Domain/);
});

test('reviewer S112 B1: access-read search blendet gesperrte Treffer aus statt abzubrechen', async (t) => {
  const { env } = setup(t);
  const f = google({ mails: { aa11bb22: { labels: ['INBOX'], headers: { From: 'a@b.example', Subject: 'Hallo' } }, cc33dd44: { labels: ['INBOX'], headers: { From: 'x@y.example', Subject: 'Dein Code lautet 1' } } } });
  const r = await call(runRead, ['mail', 'hello', 'search', 'x'], { fetchImpl: f, env });
  assert.equal(r.code, 0, r.err);
  assert.equal(r.json.anzahl, 1);
  assert.equal(r.json.ausgeblendet, 1);
});

test('reviewer S112 B2: --attach/--body-file aus einem Git-Repo unterhalb der Ablage abgelehnt', async (t) => {
  const { env, ablage } = setup(t);
  fs.mkdirSync(path.join(ablage, 'repo', '.git'), { recursive: true });
  fs.writeFileSync(path.join(ablage, 'repo', 'geheim.txt'), 'x');
  const f = google();
  const r = await call(runMail, ['draft', '--from', 'hello', '--to', 'a@b.example', '--subject', 's', '--body-file', path.join(ablage, 'repo', 'geheim.txt')], { fetchImpl: f, env });
  assert.equal(r.code, 1);
  assert.match(r.err, /Git-Repo/);
  assert.equal(f.log.length, 0);
});

test('reviewer S112 B3: Entwurf nur über den Schlüssel der Mail-Delegierung, nie über ein anderes delegated-Konto', async (t) => {
  const { env } = setup(t, { ...KONFIG, accounts: { ...KONFIG.accounts, ext: { email: 'x@fremd.example', delegated: 'sa-alt.json' } } });
  const f = google();
  const r = await call(runMail, ['draft', '--from', 'ext', '--to', 'a@b.example', '--subject', 's', '--body', 'b'], { fetchImpl: f, env });
  assert.equal(r.code, 1);
  assert.match(r.err, /nur über die Mail-Delegierung/);
  const { mailDelegation, ...ohne } = KONFIG;
  const { env: env2 } = setup(t, { ...ohne, accounts: { ext: { email: 'x@fremd.example', delegated: 'sa-alt.json' } }, filesAccount: undefined });
  const s = await call(runMail, ['draft', '--from', 'ext', '--to', 'a@b.example', '--subject', 's', '--body', 'b'], { fetchImpl: f, env: env2 });
  assert.equal(s.code, 1);
  assert.match(s.err, /nur über die Mail-Delegierung/);
  assert.equal(f.log.length, 0);
});

test('reviewer S112 N1/N2/N12: Antwort auf eigene Mail geht an deren Empfänger; @ im Anzeigenamen; Prototyp-Namen', async (t) => {
  const { env } = setup(t);
  const f = google({ mails: { ee55ff66: { labels: ['SENT'], headers: { From: `Mail <mail@${DOM}>`, To: 'Kunde <k@kunde.example>', Subject: 'Re: Frage', 'Message-ID': '<m@x.example>' } } } });
  const r = await call(runMail, ['draft', '--from', 'mail', '--reply-to', 'ee55ff66', '--body', 'Nachtrag'], { fetchImpl: f, env });
  assert.equal(r.code, 0, r.err);
  assert.deepEqual(r.json.an, ['Kunde <k@kunde.example>']);
  const { addressList } = await import('../src/mail/draft.js');
  assert.throws(() => addressList('kunde@firma.example <angreifer@evil.example>', 'to'), /keine Adresse/);
  const c = validateConfig(KONFIG);
  for (const w of ['constructor', 'toString']) assert.equal(resolveMailbox(c, w).email, `${w.toLowerCase()}@${DOM}`);
  assert.throws(() => resolveMailbox(c, '__proto__'), /ungültig/);
});

test('S244/S245: Anzeigename gleich der Adresse ist erlaubt (reduziert auf die Adresse), nur dann darf er ein @ tragen', async () => {
  const { addressList } = await import('../src/mail/draft.js');
  assert.deepEqual(addressList('"a@b.example" <a@b.example>', 'to'), ['a@b.example']);
  assert.deepEqual(addressList('"florian@wagemut.example" <florian@wagemut.example>', 'to'), ['florian@wagemut.example']);
  assert.deepEqual(addressList('A@B.Example <a@b.example>', 'to'), ['a@b.example']);
  assert.throws(() => addressList('"a@b.example" <c@evil.example>', 'to'), /keine Adresse/);
  assert.throws(() => addressList('a@b.example <c@evil.example>', 'to'), /keine Adresse/);
  // S245: weitere Wörter neben der Adresse selbst täuschen nichts vor, der Name fällt weg
  assert.deepEqual(addressList('"x a@b.example" <a@b.example>', 'to'), ['a@b.example']);
  assert.deepEqual(addressList('"a@b.example" "a@b.example" <a@b.example>', 'to'), ['a@b.example']);
  // Codex PR #18 P1: Kommentar in <> ist kein Teil der Adresse (Name zeigt „kunde(x)@…“, Empfänger kunde@…)
  assert.throws(() => addressList('"kunde(comment)@firma.example" <kunde(comment)@firma.example>', 'to'), /keine Adresse/);
  // Codex PR #18 P1: Unicode-Faltung (U+212A Kelvin → k) macht keine gleiche Mailbox
  assert.throws(() => addressList('"kunde@firma.example" <\u212Aunde@firma.example>', 'to'), /keine Adresse/);
  // reviewer PR #18 (Bestand N2): \" im Quoted-String; nach RFC ein Empfänger angreifer@ mit der Kundenadresse im Namen
  assert.throws(() => addressList('"a\\" <kunde@firma.example>, \\"" <angreifer@evil.example>', 'to'), /keine Adresse/);
  // S245: NBSP vor <> gehört zum Namen; der fällt weg, Empfänger bleibt die Adresse in <>
  assert.deepEqual(addressList('"a@b.example"\u00A0<a@b.example>', 'to'), ['a@b.example']);
  assert.throws(() => addressList('"a@b.example"\u00A0<c@evil.example>', 'to'), /keine Adresse/);
});

test('S244: Antwort auf eine Mail mit From „"x@y" <x@y>“ legt den Entwurf an (Ninas Fall 07.12.)', async (t) => {
  const { env } = setup(t);
  const f = google({ mails: {
    a1b2c3d4: { labels: ['INBOX'], headers: { From: '"florian@wagemut.example" <florian@wagemut.example>', Subject: 'Frage', 'Message-ID': '<f@wagemut.example>' } },
    a1b2c3d5: { labels: ['INBOX'], headers: { From: '"florian@wagemut.example" <angreifer@evil.example>', Subject: 'Frage', 'Message-ID': '<g@evil.example>' } },
  } });
  const r = await call(runMail, ['draft', '--from', 'mail', '--reply-to', 'a1b2c3d4', '--body', 'Antwort'], { fetchImpl: f, env });
  assert.equal(r.code, 0, r.err);
  assert.deepEqual(r.json.an, ['florian@wagemut.example']);
  const s = await call(runMail, ['draft', '--from', 'mail', '--reply-to', 'a1b2c3d5', '--body', 'Antwort'], { fetchImpl: f, env });
  assert.notEqual(s.code, 0);
  assert.match(s.err, /keine Adresse/);
});

test('S245: legitime Namen mit der Adresse selbst werden auf die nackte Adresse reduziert', async () => {
  const { addressList } = await import('../src/mail/draft.js');
  assert.deepEqual(addressList("'florian@wagemut.example' <florian@wagemut.example>", 'to'), ['florian@wagemut.example']);
  assert.deepEqual(addressList('"Florian (florian@wagemut.example)" <florian@wagemut.example>', 'to'), ['florian@wagemut.example']);
  assert.deepEqual(addressList('"Florian Florian@Wagemut.example" <florian@wagemut.example>', 'to'), ['florian@wagemut.example']);
  // Name ohne @ bleibt wie gehabt
  assert.deepEqual(addressList('"Doe, Jane" <jane@example.org>', 'to'), ['"Doe, Jane" <jane@example.org>']);
  // fremde Adresse im Namen bleibt gesperrt (N2), auch neben der eigenen
  assert.throws(() => addressList('"Florian (kunde@firma.example)" <florian@wagemut.example>', 'to'), /keine Adresse/);
  assert.throws(() => addressList('"florian@wagemut.example kunde@firma.example" <florian@wagemut.example>', 'to'), /keine Adresse/);
  assert.throws(() => addressList('"kunde@ firma.example" <florian@wagemut.example>', 'to'), /keine Adresse/);
});

test('S245: Encoded-Word im Anzeigenamen wird nicht durchgereicht (Mailprogramme zeigen es dekodiert)', async () => {
  const { addressList } = await import('../src/mail/draft.js');
  const ew = `=?UTF-8?B?${Buffer.from('kunde@firma.example', 'utf8').toString('base64')}?=`;
  assert.deepEqual(addressList(`${ew} <angreifer@evil.example>`, 'to'), ['angreifer@evil.example']);
  assert.deepEqual(addressList(`"${ew}" <angreifer@evil.example>`, 'to'), ['angreifer@evil.example']);
  assert.deepEqual(addressList('=?ISO-8859-1?Q?M=FCller?= <m@firma.example>', 'to'), ['m@firma.example']);
});

test('S245: Kommentar über die Trennstelle und Klammern außerhalb von Anführungszeichen gesperrt', async () => {
  const { addressList } = await import('../src/mail/draft.js');
  // nach RFC 5322 EIN Empfänger angreifer@ (Kommentar „(a <kunde@x>, b)“), unser Splitter sähe kunde@ und angreifer@
  assert.throws(() => addressList('(a <kunde@firma.example>, b) <angreifer@evil.example>', 'to'), /keine Adresse/);
  assert.throws(() => addressList('kunde(x)@firma.example', 'to'), /keine Adresse/);
});

test('S245: Homoglyph-@ (U+FF20, U+FE6B) im Namen gesperrt', async () => {
  const { addressList } = await import('../src/mail/draft.js');
  assert.throws(() => addressList('"kunde＠firma.example" <angreifer@evil.example>', 'to'), /keine Adresse/);
  assert.throws(() => addressList('kunde﹫firma.example <angreifer@evil.example>', 'to'), /keine Adresse/);
  assert.throws(() => addressList('"kunde＠firma.example" <kunde@firma.example>', 'to'), /keine Adresse/);
});

test('S245: draftMail gibt die geprüfte Liste weiter; reduzierte Adresse steht so im Entwurf', async (t) => {
  const { env } = setup(t);
  const f = google();
  const r = await call(runMail, ['draft', '--from', 'hello', '--to', "'a@b.example' <a@b.example>, \"Doe, Jane\" <jane@example.org>", '--subject', 's', '--body', 'b'], { fetchImpl: f, env });
  assert.equal(r.code, 0, r.err);
  assert.deepEqual(r.json.an, ['a@b.example', '"Doe, Jane" <jane@example.org>']);
  assert.match(rawOf(draftCalls(f)[0]), /^To: a@b\.example, "Doe, Jane" <jane@example\.org>\r$/m);
});

test('S245 (Codex PR #19): Zeilenumbruch auch am Rand und , ; : [ ] in der Adresse gesperrt (auch als Array)', async () => {
  const { addressList } = await import('../src/mail/draft.js');
  assert.throws(() => addressList('\na@example.org', 'to'), /keine Adresse/);
  assert.throws(() => addressList(['a@example.org\r'], 'to'), /keine Adresse/);
  // als Array kein Splitter: „a,b@…“ in <> läsen Mailprogramme als zwei Empfänger, „a:b@…“ als Gruppe
  for (const x of ['Name <a,b@evil.example>', '=?UTF-8?Q?Kunde?= <a:b@evil.example>', 'a;b@evil.example', '<a[b]@evil.example>']) {
    assert.throws(() => addressList([x], 'to'), /keine Adresse/, x);
  }
});

test('S245 (Fable PR #19): ausgeglichener Kommentar im Namen → nackte Adresse; verschachtelt/offen gesperrt', async () => {
  const { addressList } = await import('../src/mail/draft.js');
  assert.deepEqual(addressList('Müller (Firma) <m@firma.example>', 'to'), ['m@firma.example']);
  assert.deepEqual(addressList('Florian (florian@wagemut.example) <florian@wagemut.example>', 'to'), ['florian@wagemut.example']);
  assert.throws(() => addressList('Florian (kunde@firma.example) <florian@wagemut.example>', 'to'), /keine Adresse/);
  assert.throws(() => addressList('a ((b)) <m@firma.example>', 'to'), /keine Adresse/);
  assert.throws(() => addressList('a (b <m@firma.example>', 'to'), /keine Adresse/);
  assert.throws(() => addressList(['(a <kunde@firma.example>, b) <angreifer@evil.example>'], 'to'), /keine Adresse/);
  // als Array: , ; im Namen außerhalb von Anführungszeichen wären für Mailprogramme zwei Einträge
  assert.throws(() => addressList(['Kunde, Firma <a@evil.example>'], 'to'), /keine Adresse/);
  assert.deepEqual(addressList(['"Kunde, Firma" <a@evil.example>'], 'to'), ['"Kunde, Firma" <a@evil.example>']);
});

test('S245 (Fable PR #19): Encoded-Word im Adressteil, Steuer-/Bidi-Zeichen und überlange Einträge gesperrt', async () => {
  const { addressList } = await import('../src/mail/draft.js');
  assert.throws(() => addressList('=?UTF-8?B?a3VuZGVAZmlybWEuZXhhbXBsZQ==?=@evil.example', 'to'), /keine Adresse/);
  assert.throws(() => addressList('Kunde <=?utf-8?Q?kunde=40firma.example=00?=@evil.example>', 'to'), /keine Adresse/);
  assert.throws(() => addressList('a\x01b@evil.example', 'to'), /keine Adresse/);
  assert.throws(() => addressList('Kunde \u202E<ed.amrif@ofni.de>', 'to'), /keine Adresse/);
  assert.throws(() => addressList('\u202Eed.amrif@ofni.de', 'to'), /keine Adresse/);
  assert.deepEqual(addressList('"Max\tMuster" <m@firma.example>', 'to'), ['"Max\tMuster" <m@firma.example>']);
  const t0 = Date.now();
  assert.throws(() => addressList(`a${' '.repeat(80000)}b <m@firma.example>`, 'to'), /keine Adresse/);
  assert.ok(Date.now() - t0 < 200, 'lange Eingabe ohne Regex-Laufzeit');
});

test('S245 (Fable PR #19 N1): to ohne Adresse (",", "", []) ohne replyTo legt keinen Entwurf an', async (t) => {
  const { env } = setup(t);
  const f = google();
  for (const to of [',', ' ', ';;']) {
    const r = await call(runMail, ['draft', '--from', 'hello', '--to', to, '--subject', 's', '--body', 'b'], { fetchImpl: f, env });
    assert.notEqual(r.code, 0, to);
  }
  assert.equal(draftCalls(f).length, 0);
});

// ---------------------------------------------------------------------------------------------------------------
// S360 „Exit 2 nur vor dem einzigen schreibenden Aufruf“: Vertrag mit mail-replies (james-config, S359). Der Abnehmer
// wertet Exit 2 von access-mail draft als „sicher nichts angelegt“ (kein Zweifel-Merker, Wiederholung erlaubt). Darum:
// jeder Aufruffehler (usage → Exit 2) fällt, bevor drafts.create läuft; jeder Fehler danach ist Exit 1 und sagt
// „NICHT wiederholen“. Wer eine usage-Prüfung hinter createCheckedDraft legt, macht diese Tests rot.
// ---------------------------------------------------------------------------------------------------------------
/**
 * Attrappe mit gestörter Antwort von drafts.create: Der Aufruf geht durch (und ist geloggt), die Antwort ist
 * `f.antwort(r)`. Eine Attrappe je Test: das Token des Dienstkontos ist im Prozess gecacht.
 */
function draftsGestoert(base) {
  const f = async (url, init = {}) => {
    const r = await base(url, init);
    const istEntwurf = (init.method ?? 'GET') === 'POST' && /\/drafts$/.test(new URL(url).pathname);
    return istEntwurf ? f.antwort(r) : r;
  };
  f.antwort = (r) => r;
  f.log = base.log;
  return f;
}
const antwortMit = (status, body, { kaputt = false } = {}) => () => ({ ok: status < 400, status, json: async () => { if (kaputt) throw new SyntaxError('kein JSON'); return body; } });
const NACH_DEM_AUFRUF = {
  'API 500': antwortMit(500, { error: { message: 'backend' } }),
  'API 503': antwortMit(503, {}),
  'Verbindung abgebrochen': () => { throw Object.assign(new TypeError('fetch failed'), { cause: { code: 'ECONNRESET' } }); },
  'Zeitlimit': () => { throw Object.assign(new Error('aborted'), { name: 'AbortError' }); },
  '200 ohne Entwurfs-ID': antwortMit(200, {}),
  '200 ohne JSON': antwortMit(200, null, { kaputt: true }),
  '200 ohne message/threadId': antwortMit(200, { id: 'r-9' }),
  '200 mit fremdem Verlauf': antwortMit(200, { id: 'r-9', message: { id: 'm-9', threadId: 't-fremd' } }),
  'API 400': antwortMit(400, { error: { message: 'Invalid' } }),
  'API 403': antwortMit(403, { error: { message: 'Delegation denied' } }),
};
// Fehler, bei denen Google den Entwurf angelegt haben kann: Exit 1 und „NICHT wiederholen“ (createCheckedDraft)
const EVTL_ANGELEGT = new Set(['API 500', 'API 503', 'Verbindung abgebrochen', 'Zeitlimit', '200 ohne Entwurfs-ID', '200 ohne JSON']);
const AUSGANG = { abc123def: { labels: ['INBOX'], headers: { From: 'Kunde <k@kunde.example>', Subject: 'Frage', 'Message-ID': '<o@kunde.example>' } } };

test('S360: jeder Exit 2 von access-mail draft endet, bevor drafts.create aufgerufen wurde', async (t) => {
  const { env, ablage } = setup(t);
  fs.writeFileSync(path.join(ablage, 'b.txt'), 'x');
  const mails = {
    ...AUSGANG,
    ohneabs1: { labels: ['INBOX'], headers: { Subject: 'ohne From', 'Message-ID': '<x1@k.example>' } },
    kaputt22: { labels: ['INBOX'], headers: { From: 'kein absender', Subject: 'S', 'Message-ID': '<x2@k.example>' } },
    eigen333: { labels: ['INBOX'], headers: { From: `hello@${DOM}`, Subject: 'S', 'Message-ID': '<x3@k.example>' } },
  };
  const neu = ['--from', 'hello', '--to', 'a@b.example', '--subject', 's'];
  const faelle = {
    'ohne Befehl': [],
    'Befehl unbekannt': ['send', ...neu, '--body', 'b'],
    'Argument zu viel': ['draft', 'extra', ...neu, '--body', 'b'],
    'Option unbekannt': ['draft', ...neu, '--body', 'b', '--send'],
    'Option ohne Wert': ['draft', ...neu, '--body'],
    'Option doppelt': ['draft', ...neu, '--to', 'c@d.example', '--body', 'b'],
    'Flag mit Wert': ['draft', ...neu, '--body', 'b', '--html=ja'],
    'ohne --from': ['draft', '--to', 'a@b.example', '--subject', 's', '--body', 'b'],
    'ohne Text': ['draft', ...neu],
    '--body und --body-file': ['draft', ...neu, '--body', 'b', '--body-file', path.join(ablage, 'b.txt')],
    'ohne --subject': ['draft', '--from', 'hello', '--to', 'a@b.example', '--body', 'b'],
    'Betreff mit Umbruch': ['draft', '--from', 'hello', '--to', 'a@b.example', '--subject', 's\nBcc: x@y.example', '--body', 'b'],
    '--body-file relativ': ['draft', ...neu, '--body-file', 'b.txt'],
    'zu viele Anhänge': ['draft', ...neu, '--body', 'b', ...Array.from({ length: 11 }, () => ['--attach', path.join(ablage, 'b.txt')]).flat()],
    'Postfach leer': ['draft', '--from', '', '--to', 'a@b.example', '--subject', 's', '--body', 'b'],
    'to ohne Adresse': ['draft', '--from', 'hello', '--to', ',', '--subject', 's', '--body', 'b'],
    'to täuschend': ['draft', '--from', 'hello', '--to', '"kunde@firma.example" <angreifer@evil.example>', '--subject', 's', '--body', 'b'],
    'cc ungültig': ['draft', ...neu, '--cc', 'kein@', '--body', 'b'],
    'reply-to keine ID': ['draft', '--from', 'hello', '--reply-to', '../send', '--body', 'b'],
    'Ausgangsmail ohne Absender': ['draft', '--from', 'hello', '--reply-to', 'ohneabs1', '--body', 'b'],
    'Ausgangsmail mit kaputtem Absender': ['draft', '--from', 'hello', '--reply-to', 'kaputt22', '--body', 'b'],
    'eigene Mail ohne To': ['draft', '--from', 'hello', '--reply-to', 'eigen333', '--body', 'b'],
  };
  const f = google({ mails });
  for (const [name, argv] of Object.entries(faelle)) {
    const r = await call(runMail, argv, { fetchImpl: f, env });
    assert.equal(r.code, 2, `${name}: Exit ${r.code} statt 2 (${r.err.split('\n')[0]})`);
    assert.equal(draftCalls(f).length, 0, `${name}: Exit 2 nach drafts.create`);
  }
  // Gegenprobe: dieselbe Attrappe legt bei gültigem Aufruf einen Entwurf an (die Fälle oben scheitern nicht am Aufbau)
  assert.equal((await call(runMail, ['draft', '--from', 'hello', '--reply-to', 'abc123def', '--body', 'b'], { fetchImpl: f, env })).code, 0);
  assert.equal(draftCalls(f).length, 1);
});

test('S360: draftMail (Bibliothek) wirft usage nur, bevor drafts.create aufgerufen wurde', async (t) => {
  const { dir } = setup(t);
  const { draftMail } = await import('../src/mail/draft.js');
  const { configureGmailGuard } = await import('../src/gmail.js');
  configureGmailGuard({ blockedLabel: 'agent-no-read', requireLabel: true, blockSecurityContent: true });
  const basis = { keyFile: path.join(dir, 'sa-mail-test.json'), mailbox: `hello@${DOM}` };
  const faelle = {
    'text und html': { to: 'a@b.example', subject: 's', text: 't', html: '<p>h</p>' },
    'weder text noch html': { to: 'a@b.example', subject: 's' },
    'ohne to': { subject: 's', text: 't' },
    'ohne subject': { to: 'a@b.example', text: 't' },
    'subject mit Umbruch': { to: 'a@b.example', subject: 's\r\nBcc: x@y.example', text: 't' },
    'to leer (Array)': { to: [], subject: 's', text: 't' },
    'cc ungültig': { to: 'a@b.example', cc: ['a@b.example\nBcc: x@y.example'], subject: 's', text: 't' },
    'replyTo keine ID': { replyTo: 'a/b', text: 't' },
  };
  const f = google({ mails: AUSGANG });
  for (const [name, o] of Object.entries(faelle)) {
    await assert.rejects(draftMail({ ...basis, ...o, fetchImpl: f }), (e) => e?.usage === true, name);
    assert.equal(draftCalls(f).length, 0, `${name}: usage nach drafts.create`);
  }
});

test('S360: jeder Fehler nach drafts.create endet mit Exit 1 (nie 2); wo evtl. angelegt: „NICHT wiederholen“', async (t) => {
  const { env } = setup(t);
  const aufrufe = {
    neu: ['draft', '--from', 'hello', '--to', 'a@b.example', '--subject', 's', '--body', 'b'],
    Antwort: ['draft', '--from', 'hello', '--reply-to', 'abc123def', '--body', 'b'],
    'HTML mit cc': ['draft', '--from', 'hello', '--to', 'a@b.example', '--cc', 'c@d.example', '--subject', 's', '--body', '<p>b</p>', '--html'],
  };
  const f = draftsGestoert(google({ mails: AUSGANG }));
  for (const [art, argv] of Object.entries(aufrufe)) {
    for (const [stoerung, antwort] of Object.entries(NACH_DEM_AUFRUF)) {
      f.antwort = antwort;
      const vorher = draftCalls(f).length;
      const r = await call(runMail, argv, { fetchImpl: f, env });
      const wo = `${art} / ${stoerung}`;
      assert.equal(draftCalls(f).length, vorher + 1, `${wo}: drafts.create nicht erreicht, der Fall prüft nichts`);
      assert.notEqual(r.code, 2, `${wo}: Exit 2 nach drafts.create (${r.err.split('\n')[0]})`);
      if (EVTL_ANGELEGT.has(stoerung)) {
        assert.equal(r.code, 1, wo);
        assert.match(r.err, /NICHT wiederholen/, wo);
        assert.doesNotMatch(r.err, /^usage|access-mail: Mail-Entwürfe/m, `${wo}: Aufrufhilfe nach drafts.create`);
      }
      if (/^API 4/.test(stoerung)) assert.equal(r.code, 1, wo);
    }
  }
});

test('S360: im Code steht keine usage-Prüfung hinter dem schreibenden Aufruf', () => {
  // Nur die Stellen nach dem Aufruf, je bis zum Ende der Funktion; Kommentare zählen nicht (reviewer PR #21 N1: sonst
  // rot bei harmlosen Änderungen, z. B. neuen Funktionen dahinter oder usage-Prüfungen in Lesepfaden von gmail.js).
  // Grenze (reviewer N2): eine usage-Prüfung in einem Helfer, der nach dem Aufruf läuft, sieht dieser Test nicht.
  const ROOT = path.resolve(import.meta.dirname, '..');
  const ohneKommentare = (t) => t.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:'"`])\/\/.*$/gm, '$1');
  const lies = (d) => ohneKommentare(fs.readFileSync(path.join(ROOT, d), 'utf8'));
  /** Rumpf der Funktion `kopf` (bis zur ersten Zeile, die nur „}“ ist). */
  const rumpf = (src, kopf, d) => {
    const i = src.indexOf(kopf);
    assert.ok(i >= 0, `${d}: ${kopf} fehlt (Vertrag mit mail-replies, README § access-mail)`);
    const e = src.indexOf('\n}\n', i);
    return src.slice(i, e < 0 ? undefined : e);
  };
  /** Ab `aufruf` bis zum Ende von `teil`. */
  const danach = (teil, aufruf, d) => {
    const i = teil.indexOf(aufruf);
    assert.ok(i >= 0, `${d}: ${aufruf} fehlt (Vertrag mit mail-replies, README § access-mail)`);
    return teil.slice(i + aufruf.length);
  };
  const USAGE_RE = /\busage\s*[:=]|\.usage\b/;
  const melde = (d, wo) => `${d}: usage-Prüfung nach ${wo}; mail-replies wertet Exit 2 als „nichts angelegt“ (README § access-mail, Exit-Vertrag)`;
  const draft = lies('src/mail/draft.js');
  assert.doesNotMatch(danach(rumpf(draft, 'export async function draftMail(', 'draft.js'), 'createCheckedDraft(', 'draft.js'), USAGE_RE, melde('src/mail/draft.js', 'createCheckedDraft'));
  const cli = lies('src/mail/cli.js');
  assert.doesNotMatch(danach(rumpf(cli, 'async function cmdDraft(', 'cli.js'), 'draftMail(', 'cli.js'), USAGE_RE, melde('src/mail/cli.js', 'draftMail in cmdDraft'));
  const nachCmd = danach(rumpf(cli, 'export async function run(', 'cli.js'), 'await cmdDraft(', 'cli.js');
  const k = nachCmd.indexOf('} catch (e)');
  assert.ok(k >= 0, 'src/mail/cli.js: run ruft cmdDraft im try auf');
  assert.doesNotMatch(nachCmd.slice(0, k), USAGE_RE, melde('src/mail/cli.js', 'cmdDraft in run'));
  // createCheckedDraft selbst: seine Fehler sind Exit 1
  assert.doesNotMatch(rumpf(lies('src/gmail.js'), 'export async function createCheckedDraft(', 'gmail.js'), /\busage\b|AccessReadError/, `src/gmail.js: usage in createCheckedDraft; seine Fehler sind Exit 1 (README § access-mail, Exit-Vertrag)`);
});
