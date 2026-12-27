// access-mail (src/mail/*) und der Mail-Weg über das delegierte Dienstkonto (S112 „Ein Mail-Weg für Sessions und
// Agenten“): Entwürfe in einem frei wählbaren Postfach der Domain, Antwort in einen Verlauf, Anhänge; Senden ist nicht
// erreichbar. Ohne Netz: Google ist eine Attrappe, der Dienstkonto-Schlüssel ein frisch erzeugter Test-Schlüssel.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { call, COMPOSE, DOM, draftCalls, google, KONFIG, rawOf, READONLY, scopesAngefragt, setup } from './helpers/google-mail-fake.mjs';
import { run as runMail, USAGE as MAIL_USAGE } from '../src/mail/cli.js';
import { run as runRead } from '../src/read/cli.js';
import { validateConfig, resolveMailbox } from '../src/read/accounts.js';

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
  assert.deepEqual([resolveMailbox(c, 'hello').email, resolveMailbox(c, `Warehouse@${DOM.toUpperCase()}`).email, resolveMailbox(c, 'owner').email],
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
  const ALT = 'To: k@k.example\r\n\r\nalt';
  const f = google({ mails: {
    abc123def: { labels: ['INBOX'], headers: { From: 'k@k.example', Subject: 'S', 'Message-ID': '<o@k.example>' } },
    mit1: { labels: ['INBOX'], headers: { From: 'k@k.example', Subject: 'S', 'Message-ID': '<p@k.example>' }, thread: 't-1' },
    alt1: { labels: ['DRAFT'], headers: { To: 'k@k.example', Subject: 'Re: S' }, thread: 't-1', draftId: 'r-1', raw: Buffer.from(ALT).toString('base64url') },
    weg1: { labels: ['DRAFT'], headers: { To: 'k@k.example', Subject: 'Re: S' }, thread: 't-2', draftId: 'r-2', raw: Buffer.from(ALT).toString('base64url') },
  } });
  const STAND = createHash('sha256').update(ALT).digest('hex').slice(0, 12);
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
    ['draft', '--from', 'hello', '--reply-to', 'abc123def', '--replace', 'send', '--body', 'b'],
    ['draft', '--from', 'hello', '--reply-to', 'abc123def', '--replace', '../drafts/send', '--body', 'b'],
    ['draft', '--from', 'hello', '--reply-to', 'mit1', '--replace', 'alt1', '--body', 'b'],
    ['draft-delete', '--from', 'hello', '--message', 'send'],
    ['draft-delete', '--from', 'hello', '--message', 'weg1', '--send'],
    ['draft-delete', '--from', 'hello', '--message', 'weg1', '--delete'],
    ...['send@weg1', 'r-2/../send@weg1', 'r-2@send', 'r-2@abc123def', 'r-2@weg1'].map((d) => ['draft-delete', '--from', `hello@${DOM}`, '--draft', `${d}.${STAND}`, '--delete']),
    ['draft', '--from', 'hello', '--to', 'a@b.example', '--subject', 's', '--replace', '../drafts/send', '--body', 'b'],
  ];
  for (const v of versuche) await call(runMail, v, { fetchImpl: f, env });
  for (const c of f.log) {
    assert.ok(!/\/send\b|sendas|%2fsend/i.test(c.url), `Versand-URL erreicht: ${c.method} ${c.url}`);
    if (c.host === 'gmail.googleapis.com' && c.method !== 'GET') {
      const ziel = { POST: 'drafts', PUT: 'drafts/r-1', DELETE: 'drafts/r-2' }[c.method];
      assert.equal(c.path, `/gmail/v1/users/hello@${DOM}/${ziel}`, 'nur drafts.create, drafts.update und drafts.delete');
    }
  }
  assert.deepEqual(draftCalls(f).map((c) => c.method), ['POST', 'POST', 'PUT', 'DELETE'], 'nur die vier gültigen Aufrufe');
  assert.doesNotMatch(MAIL_USAGE, /\bsend\b/i);
});

test('access-mail schreibt im Code nur über createCheckedDraft, updateCheckedDraft und deleteCheckedDraft (kein gmailPost, kein PUT/DELETE, kein Senden)', () => {
  const ROOT = path.resolve(import.meta.dirname, '..');
  // Was src/mail aus gmail.js holt, steht hier als feste Liste: Jede weitere (schreibende) Funktion fällt auf
  const GMAIL_ERLAUBT = ['configureGmailGuard', 'watchDraftWrites', 'createCheckedDraft', 'updateCheckedDraft', 'deleteCheckedDraft', 'checkedDraftId', 'draftExists', 'draftUnchanged', 'emailOf', 'GMAIL_COMPOSE', 'GMAIL_READONLY', 'gmailGet', 'headerOf', 'htmlToText', 'messageText', 'msgIdList', 'PART_MAX'];
  const dateien = [...fs.readdirSync(path.join(ROOT, 'src/mail')).map((f) => `src/mail/${f}`), 'bin/access-mail.mjs'];
  for (const d of dateien) {
    const src = fs.readFileSync(path.join(ROOT, d), 'utf8');
    for (const m of ['PUT', 'PATCH', 'DELETE']) assert.ok(!new RegExp(`['"\`]${m}['"\`]`).test(src), `${d}: ${m}`);
    const imp = [...src.matchAll(/import\s*\{([^}]*)\}\s*from\s*'([^']+)'/g)].flatMap((m) => m[1].split(',').map((x) => x.trim().split(/\s+as\s+/)[0]));
    for (const w of ['gmailPost', 'createDraft', 'readPortalCodeMails']) assert.ok(!imp.includes(w), `${d}: importiert ${w}`);
    const ausGmail = [...src.matchAll(/import\s*\{([^}]*)\}\s*from\s*'[^']*\/gmail\.js'/g)].flatMap((m) => m[1].split(',').map((x) => x.trim().split(/\s+as\s+/)[0]).filter(Boolean));
    for (const w of ausGmail) assert.ok(GMAIL_ERLAUBT.includes(w), `${d}: importiert ${w} aus gmail.js`);
    assert.ok(!/import\s*\*|import\(/.test(src), `${d}: Sammel- oder dynamischer Import`);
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
  f.leeren = base.leeren;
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
    '--delete bei draft': ['draft', ...neu, '--body', 'b', '--delete'],
    '--message bei draft': ['draft', ...neu, '--body', 'b', '--message', 'alt1'],
    '--replace ohne --reply-to und ohne --subject': ['draft', '--from', 'hello', '--to', 'a@b.example', '--replace', 'alt1', '--body', 'b'],
    '--replace ohne --reply-to und ohne --to': ['draft', '--from', 'hello', '--subject', 's', '--replace', 'alt1', '--body', 'b'],
    '--replace mit Liste': ['draft', '--from', 'hello', '--reply-to', 'abc123def', '--replace', 'alt1,alt2', '--body', 'b'],
    '--replace leer': ['draft', '--from', 'hello', '--reply-to', 'abc123def', '--replace=', '--body', 'b'],
    '--replace ist die Ausgangsmail': ['draft', '--from', 'hello', '--reply-to', 'abc123def', '--replace', 'abc123def', '--body', 'b'],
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
      f.leeren();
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
  for (const aufruf of ['createCheckedDraft(', 'replaceDraft(']) assert.doesNotMatch(danach(rumpf(draft, 'export async function draftMail(', 'draft.js'), aufruf, 'draft.js'), USAGE_RE, melde('src/mail/draft.js', aufruf));
  assert.doesNotMatch(danach(rumpf(draft, 'async function replaceDraft(', 'draft.js'), 'updateCheckedDraft(', 'draft.js'), USAGE_RE, melde('src/mail/draft.js', 'updateCheckedDraft'));
  const cli = lies('src/mail/cli.js');
  assert.doesNotMatch(danach(rumpf(cli, 'async function cmdDraft(', 'cli.js'), 'draftMail(', 'cli.js'), USAGE_RE, melde('src/mail/cli.js', 'draftMail in cmdDraft'));
  const nachCmd = danach(rumpf(cli, 'export async function run(', 'cli.js'), 'await cmdDraft(', 'cli.js');
  const k = nachCmd.indexOf('} catch (e)');
  assert.ok(k >= 0, 'src/mail/cli.js: run ruft cmdDraft im try auf');
  assert.doesNotMatch(nachCmd.slice(0, k), USAGE_RE, melde('src/mail/cli.js', 'cmdDraft in run'));
  // createCheckedDraft selbst: seine Fehler sind Exit 1
  for (const fn of ['createCheckedDraft', 'updateCheckedDraft']) assert.doesNotMatch(rumpf(lies('src/gmail.js'), `export async function ${fn}(`, 'gmail.js'), /\busage\b|AccessReadError/, `src/gmail.js: usage in ${fn}; seine Fehler sind Exit 1 (README § access-mail, Exit-Vertrag)`);
});

// ---------------------------------------------------------------------------------------------------------------
// S361 „Exit 2 auch hinter Hilfsaufrufen ausschließen“: Der Strukturtest oben sieht nicht in Helfer. Hier wirft ein Helfer
// nach dem Absenden: beim Anlegen draftLink (liest die Verlauf-ID aus der Antwort), beim Ersetzen probe (liest die
// Zahl der Pausen, nachdem die erste Gegenprobe gescheitert ist).
// ---------------------------------------------------------------------------------------------------------------
const NACH_ABSENDEN = {
  Anlegen: async (t, fehler) => {
    const { env, dir } = setup(t);
    fs.writeFileSync(path.join(dir, 'draft-links.json'), JSON.stringify({ [`hello@${DOM}`]: 'https://app.example.org/t/' }));
    const f = draftsGestoert(google());
    f.antwort = antwortMit(200, { id: 'r-9', message: { id: 'm-9', threadId: { toString() { throw fehler; } } } });
    const r = await call(runMail, ['draft', '--from', 'hello', '--to', 'a@b.example', '--subject', 's', '--body', 'b'], { fetchImpl: f, env });
    return { r, methoden: draftCalls(f).map((c) => c.method) };
  },
  Ersetzen: async (t, fehler) => {
    const { env } = setup(t);
    const base = google({ mails: {
      mit1: { labels: ['INBOX'], headers: { From: 'k@k.example', Subject: 'S', 'Message-ID': '<p@k.example>' }, thread: 't-1' },
      alt1: { labels: ['DRAFT'], headers: { To: 'k@k.example', Subject: 'Re: S' }, thread: 't-1', draftId: 'r-1', raw: Buffer.from('To: k@k.example\r\n\r\nalt').toString('base64url') },
    } });
    const f = async (url, init = {}) => {
      if (draftCalls(base).length && /\/threads\//.test(String(url))) return antwortMit(429, { error: { message: 'Rate' } })();
      return base(url, init);
    };
    const probeDelaysMs = { get length() { throw fehler; } };
    const r = await call(runMail, ['draft', '--from', 'hello', '--reply-to', 'mit1', '--replace', 'alt1', '--body', 'b'], { fetchImpl: f, env, probeDelaysMs });
    return { r, methoden: draftCalls(base).map((c) => c.method) };
  },
};
const METHODE = { Anlegen: 'POST', Ersetzen: 'PUT' };
/** Exit 1, „NICHT wiederholen“, keine Aufrufhilfe, und nirgends „nichts angelegt/geändert“ (auch nicht als JSON). */
function assertEvtlGeschrieben({ r, methoden }, art) {
  assert.deepEqual(methoden, [METHODE[art]], `${art}: nicht genau einmal geschrieben, der Fall prüft nichts (${r.err.split('\n')[0]})`);
  assert.equal(r.code, 1, `${art}: Exit ${r.code} nach dem Absenden (${r.err.split('\n')[0]})`);
  assert.match(r.err, /NICHT wiederholen/, art);
  assert.doesNotMatch(r.err, /access-mail: Mail-Entwürfe/, `${art}: Aufrufhilfe nach dem Absenden`);
  assert.doesNotMatch(r.err + r.out, /nichts (angelegt|geändert)|"angelegt": false|abweichungen/i, `${art}: behauptet, es sei nichts geschrieben`);
}

for (const art of Object.keys(NACH_ABSENDEN)) {
  test(`S361: usage-Fehler in einem Helfer nach dem Absenden (${art}): Exit 1, „NICHT wiederholen“`, async (t) => {
    const { AccessReadError } = await import('../src/read/accounts.js');
    assertEvtlGeschrieben(await NACH_ABSENDEN[art](t, new AccessReadError('Helfer lehnt ab', { usage: true })), art);
  });

  test(`S361: DraftExistsError nach dem Absenden (${art}): Exit 1 statt 3, „NICHT wiederholen“`, async (t) => {
    const { DraftExistsError } = await import('../src/mail/existing-draft.js');
    assertEvtlGeschrieben(await NACH_ABSENDEN[art](t, new DraftExistsError({ postfach: 'p', verlauf: 't-1', entwuerfe: [{ nachrichtId: 'x1' }] })), art);
  });

  // mail-replies liest `abweichungen` bei Exit 1 als „nichts geändert“
  test(`S361: ReplaceMismatchError nach dem Absenden (${art}): keine abweichungen in der Ausgabe`, async (t) => {
    const { ReplaceMismatchError } = await import('../src/mail/existing-draft.js');
    assertEvtlGeschrieben(await NACH_ABSENDEN[art](t, new ReplaceMismatchError({ postfach: 'p', verlauf: 't-1', nachrichtId: 'x1', abweichungen: [{ feld: 'to', alt: 'a', neu: 'b' }] })), art);
  });
}

test('S361: lange Fehlermeldung nach dem Absenden: „NICHT wiederholen“ fällt nicht der Kürzung zum Opfer', async (t) => {
  assertEvtlGeschrieben(await NACH_ABSENDEN.Anlegen(t, new Error(`${'x '.repeat(1500)}NICHT wiederholen`)), 'Anlegen');
});

test('S361: Absage 4xx nach dem Absenden: Exit 1 mit „NICHT wiederholen“, der Grund von Gmail bleibt', async (t) => {
  const { env } = setup(t);
  const f = draftsGestoert(google());
  f.antwort = NACH_DEM_AUFRUF['API 400'];
  const r = await call(runMail, ['draft', '--from', 'hello', '--to', 'a@b.example', '--subject', 's', '--body', 'b'], { fetchImpl: f, env });
  assert.equal(r.code, 1);
  assert.match(r.err, /NICHT wiederholen.*API 400: Invalid/);
});

/** draft --replace mit `eingriff(method, pfad, antwort)`: darf die Antwort der Attrappe nach dem Absenden austauschen. */
async function ersetzenMit(t, eingriff) {
  const { env } = setup(t);
  const base = google({ mails: {
    mit1: { labels: ['INBOX'], headers: { From: 'k@k.example', Subject: 'S', 'Message-ID': '<p@k.example>' }, thread: 't-1' },
    alt1: { labels: ['DRAFT'], headers: { To: 'k@k.example', Subject: 'Re: S' }, thread: 't-1', draftId: 'r-1', raw: Buffer.from('To: k@k.example\r\n\r\nalt').toString('base64url') },
  } });
  const f = async (url, init = {}) => {
    const r = await base(url, init);
    return draftCalls(base).length ? await eingriff(init.method ?? 'GET', new URL(url), r) ?? r : r;
  };
  const r = await call(runMail, ['draft', '--from', 'hello', '--reply-to', 'mit1', '--replace', 'alt1', '--no-quote', '--body', 'b'], { fetchImpl: f, env });
  return { r, methoden: draftCalls(base).map((c) => c.method) };
}

test('S361 (Codex B1): PUT-Antwort mit kaputter Nachrichten-ID: „NICHT wiederholen“ steht auch bei ReplaceUnverifiedError, Sicherung bleibt genannt', async (t) => {
  const e = await ersetzenMit(t, (m) => (m === 'PUT' ? antwortMit(200, { id: 'r-1', message: { id: { toString: null }, threadId: 't-1' } })() : null));
  assertEvtlGeschrieben(e, 'Ersetzen');
  assert.match(e.r.json.ersetzt.sicherung, /alt1\.eml$/);
});

test('S361 (Codex B2): Helfer der Gegenprobe meldet „nichts geändert“: steht weder auf stderr noch in gegenprobe.fehler', async (t) => {
  const e = await ersetzenMit(t, async (m, u, r) => {
    if (m !== 'GET' || u.searchParams.get('format') !== 'full') return null;
    const { payload, ...kopf } = await r.json();
    let tief = { mimeType: 'multipart/mixed', headers: [], parts: [] };
    for (let i = 0; i < 25; i++) tief = { mimeType: 'multipart/mixed', headers: [], parts: [tief] };
    return antwortMit(200, { ...kopf, payload: { mimeType: 'multipart/mixed', filename: '', headers: payload.headers, body: { size: 0 }, parts: [{ ...payload, filename: '' }, tief] } })();
  });
  assertEvtlGeschrieben(e, 'Ersetzen');
  assert.match(e.r.json.gegenprobe.fehler, /zu tief verschachtelt/, 'der Grund bleibt');
});

test('S361: Der Merker gilt je Aufruf: ein Aufruffehler, während und nachdem ein anderer Aufruf schreibt, bleibt Exit 2', async (t) => {
  const { env } = setup(t);
  const base = google();
  const falsch = () => call(runMail, ['draft', '--from', 'hello', '--to', ',', '--subject', 's', '--body', 'b'], { fetchImpl: base, env });
  let waehrend = null;
  const f = async (url, init = {}) => {
    const r = await base(url, init);
    if (init.method === 'POST' && /\/drafts$/.test(new URL(url).pathname)) waehrend = await falsch();
    return r;
  };
  const gut = await call(runMail, ['draft', '--from', 'hello', '--to', 'a@b.example', '--subject', 's', '--body', 'b'], { fetchImpl: f, env });
  assert.deepEqual([gut.code, waehrend?.code, (await falsch()).code], [0, 2, 2]);
});

// ---------------------------------------------------------------------------------------------------------------
// Reply-Zitat (Sascha 18.12.2026, Thema 139: „Soll einfach unten der bisherige Verlauf sein“; 14:19: Abstand zwischen
// unserem Text und dem Zitat). Fixtures erfunden.
// ---------------------------------------------------------------------------------------------------------------
const b64u = (s, enc = 'utf8') => Buffer.from(s, enc).toString('base64url');
const teil = (mimeType, inhalt, { charset = 'UTF-8', enc = 'utf8', cte = 'base64' } = {}) => ({
  mimeType, filename: '', headers: [{ name: 'Content-Type', value: `${mimeType}; charset="${charset}"` }, { name: 'Content-Transfer-Encoding', value: cte }],
  body: { size: inhalt.length, data: b64u(inhalt, enc) },
});
const KOPF = { From: 'Erika Beispiel <erika@kunde.example>', Date: 'Thu, 17 Dec 2026 09:15:00 +0100', Subject: 'Frage zur Lieferung', 'Message-ID': '<q1@kunde.example>' };
const ANHANG = { mimeType: 'application/pdf', filename: 'rechnung.pdf', headers: [], body: { attachmentId: 'att-1', size: 1000 } };
const ZITAT_MAILS = {
  htmlmail1: { labels: ['INBOX'], headers: KOPF, body: { mimeType: 'multipart/mixed', parts: [
    { mimeType: 'multipart/alternative', filename: '', parts: [
      teil('text/plain', 'Wo bleibt meine Bestellung?\nGruß Erika'),
      teil('text/html', '<html><head><style>body{display:none}</style></head><body><p>Wo bleibt meine <b>Bestellung</b>?</p>'
        + '<script>alert("x")</script><a href="javascript:alert(1)" onclick="steal()">Link</a><img src="x.png" onerror="steal()"></body></html>'),
    ] }, ANHANG] } },
  textmail1: { labels: ['INBOX'], headers: KOPF, body: { mimeType: 'text/plain', ...teil('text/plain', 'Hallo,\nwo bleibt <meine> Bestellung?\n\nGruß Erika\n') } },
  // quoted-printable im Original: Gmail liefert format=full schon ohne Transfer-Kodierung, Zeichensatz bleibt latin1
  latin1qp1: { labels: ['INBOX'], headers: KOPF, body: { mimeType: 'text/html', ...teil('text/html', '<p>Grüße aus Gascogne</p>', { charset: 'iso-8859-1', enc: 'latin1', cte: 'quoted-printable' }) } },
};
const bodyOf = (raw) => Buffer.from(raw.split('\r\n\r\n')[1].replace(/\r\n/g, ''), 'base64').toString('utf8');

test('Reply-Zitat: HTML-Ausgangsmail → gmail_quote mit Attributzeile und ihrem Text, gelesen mit format=full', async (t) => {
  const { env } = setup(t);
  const f = google({ mails: ZITAT_MAILS });
  const r = await call(runMail, ['draft', '--from', 'mail', '--reply-to', 'htmlmail1', '--body', '<p>Ist unterwegs.</p><p>Sascha</p>', '--html'], { fetchImpl: f, env });
  assert.equal(r.code, 0, r.err);
  const html = bodyOf(rawOf(draftCalls(f)[0]));
  assert.match(html, /^<p>Ist unterwegs\.<\/p><p>Sascha<\/p>/);
  assert.match(html, /<div class="gmail_quote"><div dir="ltr" class="gmail_attr">On Thu, 17 Dec 2026 09:15:00 \+0100 Erika Beispiel &lt;erika@kunde\.example&gt; wrote:<br><\/div><blockquote class="gmail_quote" style="margin:0 0 0 \.8ex;border-left:1px #ccc solid;padding-left:1ex">/);
  assert.match(html, /<p>Wo bleibt meine <b>Bestellung<\/b>\?<\/p>/);
  assert.doesNotMatch(html, /rechnung\.pdf/);
  const voll = f.log.filter((c) => c.method === 'GET' && c.q.format === 'full').map((c) => c.path.split('/').slice(-2).join('/'));
  assert.deepEqual(voll, ['threads/t-htmlmail1'], 'der Verlauf einmal mit format=full gelesen (S578), sonst nichts');
  assert.ok(!f.log.some((c) => /attachments/.test(c.path)), 'kein Anhang gelesen');
  assert.deepEqual([...new Set(scopesAngefragt(f).map((x) => x[1]))].sort(), [COMPOSE, READONLY].sort());
});

test('Reply-Zitat: Skript, Event-Handler, javascript:-Link und Stilblock der Ausgangsmail fallen weg', async (t) => {
  const { env } = setup(t);
  const f = google({ mails: ZITAT_MAILS });
  const r = await call(runMail, ['draft', '--from', 'mail', '--reply-to', 'htmlmail1', '--body', '<p>x</p>', '--html'], { fetchImpl: f, env });
  assert.equal(r.code, 0, r.err);
  const html = bodyOf(rawOf(draftCalls(f)[0]));
  assert.match(html, /gmail_quote/);
  assert.doesNotMatch(html, /<script|alert\("x"\)|javascript:|onclick|onerror|steal|display:none|<html|<body|<head/i);
  assert.match(html, /<a>Link<\/a><img src="x\.png">/);
});

test('Reply-Zitat: Klartext-Ausgangsmail → „On … wrote:“ und jede Zeile mit „> “; im HTML escapt mit <br>', async (t) => {
  const { env } = setup(t);
  const f = google({ mails: ZITAT_MAILS });
  const r = await call(runMail, ['draft', '--from', 'mail', '--reply-to', 'textmail1', '--body', 'Ist unterwegs.\nSascha'], { fetchImpl: f, env });
  assert.equal(r.code, 0, r.err);
  const raw = rawOf(draftCalls(f)[0]);
  assert.match(raw, /Content-Type: text\/plain/);
  assert.equal(bodyOf(raw), 'Ist unterwegs.\nSascha\n\nOn Thu, 17 Dec 2026 09:15:00 +0100 Erika Beispiel <erika@kunde.example> wrote:\n'
    + '> Hallo,\n> wo bleibt <meine> Bestellung?\n> \n> Gruß Erika\n');
  f.leeren();
  const h = await call(runMail, ['draft', '--from', 'mail', '--reply-to', 'textmail1', '--body', '<p>x</p>', '--html'], { fetchImpl: f, env });
  assert.equal(h.code, 0, h.err);
  assert.match(bodyOf(rawOf(draftCalls(f).at(-1))), /padding-left:1ex">Hallo,<br>\nwo bleibt &lt;meine&gt; Bestellung\?<br>\n<br>\nGruß Erika<\/blockquote><\/div>$/);
});

test('Reply-Zitat: Zeichensatz des Teils (latin1, Original quoted-printable) wird richtig dekodiert', async (t) => {
  const { env } = setup(t);
  const f = google({ mails: ZITAT_MAILS });
  const r = await call(runMail, ['draft', '--from', 'mail', '--reply-to', 'latin1qp1', '--body', 'Danke'], { fetchImpl: f, env });
  assert.equal(r.code, 0, r.err);
  assert.match(bodyOf(rawOf(draftCalls(f)[0])), /\n> Grüße aus Gascogne\n/);
});

test('Reply-Zitat (Sascha 18.12. 14:19): Abstand zwischen unserem Text und dem Zitat, in HTML und Klartext', async (t) => {
  const { env } = setup(t);
  const f = google({ mails: ZITAT_MAILS });
  const h = await call(runMail, ['draft', '--from', 'mail', '--reply-to', 'textmail1', '--body', '<p>Sascha</p>', '--html'], { fetchImpl: f, env });
  assert.equal(h.code, 0, h.err);
  assert.match(bodyOf(rawOf(draftCalls(f)[0])), /^<p>Sascha<\/p><br><br><div class="gmail_quote">/);
  for (const [body, ende] of [['Gruß\nSascha', 'Gruß\nSascha'], ['Gruß\nSascha\n\n\n', 'Gruß\nSascha']]) {
    f.leeren();
    const r = await call(runMail, ['draft', '--from', 'mail', '--reply-to', 'textmail1', '--body', body], { fetchImpl: f, env });
    assert.equal(r.code, 0, r.err);
    assert.ok(bodyOf(rawOf(draftCalls(f).at(-1))).startsWith(`${ende}\n\nOn Thu`), `genau eine Leerzeile vor „On … wrote:“ (${JSON.stringify(body)})`);
  }
});

test('Reply-Zitat: --no-quote → kein Zitat, Ausgangsmail nur als Kopfzeilen (metadata) gelesen', async (t) => {
  const { env } = setup(t);
  const f = google({ mails: ZITAT_MAILS });
  const r = await call(runMail, ['draft', '--from', 'mail', '--reply-to', 'htmlmail1', '--body', 'Danke', '--no-quote'], { fetchImpl: f, env });
  assert.equal(r.code, 0, r.err);
  assert.equal(bodyOf(rawOf(draftCalls(f)[0])), 'Danke');
  assert.ok(!f.log.some((c) => c.q.format === 'full'), 'kein format=full');
  f.leeren();
  const s = await call(runMail, ['draft', '--from', 'mail', '--reply-to', 'htmlmail1', '--body', '<p>x</p>', '--html', '--no-quote'], { fetchImpl: f, env });
  assert.equal(s.code, 0, s.err);
  assert.ok(!f.log.some((c) => c.q.format === 'full'), 'kein format=full (HTML)');
  assert.doesNotMatch(bodyOf(rawOf(draftCalls(f).at(-1))), /gmail_quote|wrote:/);
});

test('sanitizeHtml: Skripte, Handler, gefährliche URLs, Kommentare und kaputte Tags', async () => {
  const { sanitizeHtml } = await import('../src/mail/quote.js');
  const faelle = [
    ['<p onclick="x()" class="a">t</p>', '<p class="a">t</p>'],
    ['<SCRIPT type="text/javascript">evil()</SCRIPT>ok', 'ok'],
    ['<script>evil()', ''],
    ['<a href="  JaVa&#x53;cript:alert(1)">l</a>', '<a>l</a>'],
    ['<a href="java&#09;script:alert(1)">l</a>', '<a>l</a>'],
    ['<a href="https://x.example/?a=1&amp;b=2" title=\'a"b\'>l</a>', '<a href="https://x.example/?a=1&amp;b=2" title="a&quot;b">l</a>'],
    ['<a href="mailto:a@b.example">m</a>', '<a href="mailto:a@b.example">m</a>'],
    ['<img src="data:text/html;base64,PHNjcmlwdD4=">', '<img>'],
    ['<img src="data:image/png;base64,iVBO">', '<img src="data:image/png;base64,iVBO">'],
    ['<img src=x onerror=alert(1)>', '<img src="x">'],
    ['<img src="a>b" onload="x">', '<img src="a&gt;b">'],
    ['<!--[if IE]><script>x</script><![endif]-->t', 't'],
    ['<iframe srcdoc="<script>x</script>"></iframe>t', 't'],
    ['<svg><script>x</script></svg>t', 't'],
    ['<div style="width:expression(alert(1))">t</div>', '<div>t</div>'],
    ['<div style="color:red">t</div>', '<div style="color:red">t</div>'],
    ['a < b <p', 'a &lt; b &lt;p'],
    ['<!DOCTYPE html><html><body><p>x</p></body></html>', '<p>x</p>'],
  ];
  for (const [ein, aus] of faelle) assert.equal(sanitizeHtml(ein), aus, ein);
  // linear: lange Folgen von „<“ bzw. Attributen ohne Ende
  const t0 = Date.now();
  sanitizeHtml('<a '.repeat(50_000));
  sanitizeHtml(`<p ${'x="'.repeat(50_000)}`);
  assert.ok(Date.now() - t0 < 2000, 'zu langsam');
});

// ---------------------------------------------------------------------------------------------------------------
// PR #22 Fix-Runde nach dem Review (Reply-Zitat): je Befund ein Test, der gegen den Stand 04b7fec rot lief.
// ---------------------------------------------------------------------------------------------------------------
test('PR #22 Major 1: End-Tags ohne offenes Element fallen weg, offene werden geschlossen (kein Ausbruch aus dem Zitat)', async () => {
  const { sanitizeHtml, buildQuote } = await import('../src/mail/quote.js');
  assert.equal(sanitizeHtml('<p>A</p></div></div></blockquote></div><p>B</p>'), '<p>A</p><p>B</p>');
  assert.equal(sanitizeHtml('<div><b>x</div>y'), '<div><b>x</b></div>y');
  assert.equal(sanitizeHtml('<div><p>offen'), '<div><p>offen</p></div>');
  assert.equal(sanitizeHtml('a<br>b<img src="x.png"><hr><wbr></br></img>c'), 'a<br>b<img src="x.png"><hr><wbr>c');
  const msg = { payload: { mimeType: 'text/html', headers: [{ name: 'From', value: 'k@x.example' }], body: { data: b64u('<p>A</p></div></div></blockquote></div><p>B</p>') } } };
  const { html } = buildQuote(msg);
  assert.ok(html.endsWith('<p>A</p><p>B</p></blockquote></div>'), html);
});

test('PR #22 Major 2: javascript: mit führenden Nullen in Entities und Schema vor dem ersten /?# wird abgelehnt', async () => {
  const { sanitizeHtml } = await import('../src/mail/quote.js');
  for (const href of ['&#0000000000106;avascript:alert(1)', '&#x000000006A;avascript:alert(1)', '&#X00006a&#x00061;vascript:alert(1)',
    'j&#x0000000000000061;vascript:alert(1)', 'jav\u0000ascript:alert(1)', 'xyz:alles']) {
    assert.equal(sanitizeHtml(`<a href="${href}">l</a>`), '<a>l</a>', href);
  }
  for (const href of ['https://x.example/a:b', '/pfad?x=a:b', '#a:b', 'mailto:a@b.example']) {
    assert.equal(sanitizeHtml(`<a href="${href}">l</a>`), `<a href="${href}">l</a>`, href);
  }
});

const mailOf = (payload) => ({ payload: { headers: [{ name: 'From', value: 'k@x.example' }, { name: 'Date', value: 'D' }], ...payload } });

test('PR #22 Nit 3: gekürzter HTML-Teil endet am letzten vollständigen „>“ mit „[…]“', async () => {
  const { buildQuote } = await import('../src/mail/quote.js');
  const { PART_MAX } = await import('../src/gmail.js');
  const lang = `<p>${'x'.repeat(PART_MAX - 200)}</p><p>abgeschnit<a href="https://x.example/langer-pfad`;
  const { html } = buildQuote(mailOf({ mimeType: 'text/html', body: { data: b64u(`<div>${lang}${'y'.repeat(5000)}">l</a></p></div>`) } }));
  assert.match(html, /x<\/p><p><\/p><\/div> \[…\]<\/blockquote><\/div>$/, html.slice(-200));
  assert.doesNotMatch(html, /&lt;a href/);
});

test('PR #22 Nit 4: aufeinanderfolgende text/html-Teile in multipart/mixed (Apple Mail mit Foto) werden zusammengefügt', async () => {
  const { buildQuote } = await import('../src/mail/quote.js');
  const foto = { mimeType: 'image/jpeg', filename: 'IMG_1.jpeg', headers: [{ name: 'Content-Disposition', value: 'inline; filename=IMG_1.jpeg' }], body: { attachmentId: 'a1', size: 9 } };
  const msg = mailOf({ mimeType: 'multipart/alternative', parts: [
    teil('text/plain', 'Teil eins\n\nTeil zwei'),
    { mimeType: 'multipart/mixed', parts: [teil('text/html', '<div>Teil eins</div>'), foto, teil('text/html', '<div>Teil zwei</div>')] },
  ] });
  const { html } = buildQuote(msg);
  assert.match(html, /<div>Teil eins<\/div><div>Teil zwei<\/div><\/blockquote>/);
});

test('PR #22 Nit 5: <img src="cid:…"> wird durch den alt-Text ersetzt oder weggelassen', async () => {
  const { sanitizeHtml } = await import('../src/mail/quote.js');
  assert.equal(sanitizeHtml('a<img src="cid:ii_123" alt="Foto <1>">b'), 'a[Foto &lt;1&gt;]b');
  assert.equal(sanitizeHtml('a<img src="CID:ii_123">b'), 'ab');
  assert.equal(sanitizeHtml('<img src="https://x.example/a.png" alt="A">'), '<img src="https://x.example/a.png" alt="A">');
});

test('PR #22 Nit 6: style nur mit erlaubten Eigenschaften (position, z-index u. ä. fallen weg)', async () => {
  const { sanitizeHtml } = await import('../src/mail/quote.js');
  assert.equal(sanitizeHtml('<div style="position:fixed; top:0; left:0; z-index:9999; color:red; font-size:12px">t</div>'), '<div style="color:red;font-size:12px">t</div>');
  assert.equal(sanitizeHtml('<div style="position:absolute">t</div>'), '<div>t</div>');
  assert.equal(sanitizeHtml('<p style="margin:0 0 1em; padding-left:2px; border:1px solid #ccc; text-align:center; width:100%; height:20px; background-color:#fff">t</p>'),
    '<p style="margin:0 0 1em;padding-left:2px;border:1px solid #ccc;text-align:center;width:100%;height:20px;background-color:#fff">t</p>');
  assert.equal(sanitizeHtml('<p style="background-color:url(https://x.example/t.png); color:r\\65 d; display:none; opacity:0">t</p>'), '<p>t</p>');
  assert.equal(sanitizeHtml('<p style="pos&#105;tion:fixed;color:blue">t</p>'), '<p style="color:blue">t</p>');
});

test('PR #22 Nit 7: HTML-Teil mit Content-Disposition attachment wird nicht zitiert; charset mit Leerzeichen um „=“', async () => {
  const { buildQuote } = await import('../src/mail/quote.js');
  const anhangHtml = { ...teil('text/html', '<p>GEHEIMER ANHANG</p>'), headers: [{ name: 'Content-Type', value: 'text/html' }, { name: 'Content-Disposition', value: 'Attachment' }] };
  const { html, text } = buildQuote(mailOf({ mimeType: 'multipart/mixed', parts: [teil('text/plain', 'Nur das'), anhangHtml] }));
  assert.doesNotMatch(html + text, /GEHEIMER/);
  assert.match(html, /Nur das<\/blockquote>/);
  const latin = { ...teil('text/plain', 'Grüße', { enc: 'latin1' }), headers: [{ name: 'Content-Type', value: 'text/plain; charset = "iso-8859-1"' }] };
  assert.match(buildQuote(mailOf({ mimeType: 'text/plain', ...latin })).text, /> Grüße$/);
});

test('PR #22 Ausgabe: zitat true/false im JSON; Lesefehler bei format=full bleibt Exit 1; scheitert buildQuote, Entwurf ohne Zitat', async (t) => {
  const { env } = setup(t);
  const f = google({ mails: ZITAT_MAILS });
  const mit = await call(runMail, ['draft', '--from', 'mail', '--reply-to', 'textmail1', '--body', 'Danke'], { fetchImpl: f, env });
  assert.equal(mit.code, 0, mit.err);
  assert.equal(mit.json.zitat, true);
  f.leeren();
  const ohne = await call(runMail, ['draft', '--from', 'mail', '--reply-to', 'textmail1', '--body', 'Danke', '--no-quote'], { fetchImpl: f, env });
  assert.equal(ohne.json.zitat, false);
  const neu = await call(runMail, ['draft', '--from', 'mail', '--to', `x@${DOM}`, '--subject', 's', '--body', 'Danke'], { fetchImpl: f, env });
  assert.equal(neu.json.zitat, false);
  const vorher = draftCalls(f).length;
  const lesefehler = await call(runMail, ['draft', '--from', 'mail', '--reply-to', 'gibtsnicht1', '--body', 'Danke'], { fetchImpl: f, env });
  assert.equal(lesefehler.code, 1, lesefehler.err);
  assert.equal(draftCalls(f).length, vorher, 'kein Entwurf nach Lesefehler');
  // buildQuote selbst scheitert: Entwurf entsteht, zitat false mit Grund
  f.leeren();
  const { draftMail } = await import('../src/mail/draft.js');
  const r = await draftMail({ keyFile: path.join(env.GOOGLE_CONFIG_DIR, 'sa-mail-test.json'), mailbox: `mail@${DOM}`, text: 'Danke', replyTo: 'textmail1', fetchImpl: f,
    quoteBuilder: () => { throw new Error('kaputt'); } });
  assert.equal(r.zitat, false);
  assert.match(r.zitatGrund, /kaputt/);
  assert.equal(bodyOf(rawOf(draftCalls(f).at(-1))), 'Danke');
});

test('PR #22 README: Update-Hinweis, dass das Zitat auch für Bibliotheks-Aufrufer (mail_draft) Standard ist, quote: false', () => {
  const readme = fs.readFileSync(new URL('../README.md', import.meta.url), 'utf8');
  assert.match(readme, /\*\*Update[^\n]*Zitat[\s\S]{0,600}mail_draft[\s\S]{0,400}`quote: false`/);
});
