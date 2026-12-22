// access-mail draft --replace und die Sperre gegen einen zweiten Entwurf im selben Verlauf (Sascha 22.12.2026, Thema 139:
// „Stehen in den email entwürfen exakt eine email pro kunde?“). Ohne Netz, alle Daten erfunden.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { call, COMPOSE, DOM, draftCalls, google, rawOf, READONLY, scopesAngefragt, setup } from './helpers/google-mail-fake.mjs';
import { run as runMail } from '../src/mail/cli.js';
import * as gmail from '../src/gmail.js';

const ALT_RAW = 'To: k@kunde.example\r\nSubject: Re: Frage\r\n\r\nAlter Text, ä\r\n';
const kunde = (x = {}) => ({ labels: ['INBOX'], headers: { From: 'Kunde <k@kunde.example>', Subject: 'Frage', 'Message-ID': '<o@kunde.example>' }, thread: 't-1', ...x });
const entwurf = (x = {}) => ({
  labels: ['DRAFT'], headers: { To: 'Kunde <k@kunde.example>', Subject: 'Re: Frage', Date: 'Mon, 21 Dec 2026 10:00:00 +0100' },
  thread: 't-1', draftId: 'r-1', raw: Buffer.from(ALT_RAW).toString('base64url'), ...x,
});
const MIT_ANHANG = { mimeType: 'multipart/mixed', parts: [
  { mimeType: 'text/plain', filename: '', headers: [], body: { size: 1, data: 'YQ' } },
  { mimeType: 'application/pdf', filename: 'angebot.pdf', headers: [], body: { attachmentId: 'a1', size: 9 } },
  { mimeType: 'application/pdf', filename: '', headers: [{ name: 'Content-Disposition', value: 'attachment' }], body: { attachmentId: 'a2', size: 9 } },
] };
const ANTWORT = ['draft', '--from', 'hello', '--reply-to', 'kunde1', '--body', 'Neuer Text'];
const ERSETZEN = [...ANTWORT, '--replace', 'alt1'];
// Je Attrappe ein eigenes setup(t): Das Token des Dienstkontos ist im Prozess je Schlüsseldatei gecacht.
const ordner = (dir) => path.join(dir, '.local/state/access-mail/draft-backup');
const sicherungen = (dir) => (fs.existsSync(ordner(dir)) ? fs.readdirSync(ordner(dir)) : []);
/** Attrappe mit Eingriff: `vor(method, pfad)` darf statt der echten Antwort eine eigene liefern (oder werfen). */
function mitEingriff(base, vor) {
  const f = async (url, init = {}) => {
    const u = new URL(url);
    const r = u.host === 'gmail.googleapis.com' ? await vor(init.method ?? 'GET', decodeURIComponent(u.pathname).split('/').slice(5).join('/'), u.searchParams) : undefined;
    if (r === undefined) return base(url, init);
    base.log.push({ method: init.method ?? 'GET', url: String(url), host: u.host, path: decodeURIComponent(u.pathname), q: {}, body: init.body });
    return r;
  };
  f.log = base.log;
  return f;
}
const antwort = (status, body = {}) => ({ ok: status < 400, status, json: async () => body });

// ---------------------------------------------------------------------------------------------------------------
// ohne --replace: kein zweiter Entwurf
// ---------------------------------------------------------------------------------------------------------------
test('Entwurf im Verlauf, kein --replace: Exit 3, nichts geschrieben, Ausgabe nennt ID, Empfänger, Betreff, Datum und --replace', async (t) => {
  const { env, dir } = setup(t);
  const f = google({ mails: { kunde1: kunde(), alt1: entwurf() } });
  const r = await call(runMail, ANTWORT, { fetchImpl: f, env });
  assert.equal(r.code, 3, r.err);
  assert.equal(draftCalls(f).length, 0);
  assert.equal(r.json.angelegt, false);
  assert.match(r.json.hinweis, /Nichts angelegt.*--replace/);
  assert.deepEqual(r.json.vorhandeneEntwuerfe, [{ nachrichtId: 'alt1', an: 'Kunde <k@kunde.example>', cc: null, betreff: 'Re: Frage', datum: 'Mon, 21 Dec 2026 10:00:00 +0100' }]);
  assert.match(r.err, /nichts angelegt.*--replace.*alt1/);
  assert.doesNotMatch(r.err, /kunde\.example|Frage/, 'keine Mailinhalte in der Fehlermeldung');
  assert.deepEqual(sicherungen(dir), []);
});

test('mehrere Entwürfe im Verlauf: Exit 3 nennt alle; Entwurf im Papierkorb oder in einem anderen Verlauf zählt nicht', async (t) => {
  const { env } = setup(t);
  const f = google({ mails: { kunde1: kunde(), alt1: entwurf(), alt2: entwurf({ draftId: 'r-2' }), weg3: entwurf({ labels: ['DRAFT', 'TRASH'], draftId: undefined }) } });
  const r = await call(runMail, ANTWORT, { fetchImpl: f, env });
  assert.equal(r.code, 3, r.err);
  assert.deepEqual(r.json.vorhandeneEntwuerfe.map((e) => e.nachrichtId), ['alt1', 'alt2']);
  assert.match(r.err, /2 Entwürfe.*alt1, alt2/);
  const g = google({ mails: { kunde1: kunde(), weg3: entwurf({ labels: ['DRAFT', 'TRASH'], draftId: undefined }), fremd4: entwurf({ thread: 't-2' }) } });
  const s = await call(runMail, ANTWORT, { fetchImpl: g, env: setup(t).env });
  assert.equal(s.code, 0, s.err);
  assert.deepEqual(draftCalls(g).map((c) => c.method), ['POST']);
});

test('ohne --reply-to bleibt alles wie bisher: neuer Entwurf, kein Lesen, kein gmail.readonly', async (t) => {
  const { env } = setup(t);
  const f = google({ mails: { alt1: entwurf() } });
  const r = await call(runMail, ['draft', '--from', 'hello', '--to', 'k@kunde.example', '--subject', 's', '--body', 'b'], { fetchImpl: f, env });
  assert.equal(r.code, 0, r.err);
  assert.deepEqual([...new Set(scopesAngefragt(f).map((x) => x[1]))], [COMPOSE]);
});

// ---------------------------------------------------------------------------------------------------------------
// --replace
// ---------------------------------------------------------------------------------------------------------------
test('--replace: genau ein PUT auf genau diesen Entwurf, gesichert (700/600), Gegenprobe ok, kein weiterer Scope', async (t) => {
  const { env, dir } = setup(t);
  const f = google({ mails: { kunde1: kunde(), alt1: entwurf(), fremd4: entwurf({ thread: 't-2', draftId: 'r-4' }) } });
  const r = await call(runMail, ERSETZEN, { fetchImpl: f, env });
  assert.equal(r.code, 0, r.err);
  const d = draftCalls(f);
  assert.deepEqual(d.map((c) => [c.method, c.path]), [['PUT', `/gmail/v1/users/hello@${DOM}/drafts/r-1`]]);
  const body = JSON.parse(d[0].body);
  assert.deepEqual([body.id, body.message.threadId], ['r-1', 't-1']);
  assert.match(rawOf(d[0]), /In-Reply-To: <o@kunde\.example>/);
  assert.match(r.json.hinweis, /Entwurf ersetzt, NICHT gesendet/);
  assert.deepEqual([r.json.entwurfId, r.json.nachrichtId, r.json.verlauf], ['r-1', 'alt1n', 't-1']);
  assert.deepEqual(r.json.gegenprobe, { ok: true, entwuerfeImVerlauf: ['alt1n'] });
  const { sicherung, ...alt } = r.json.ersetzt;
  assert.deepEqual(alt, { nachrichtId: 'alt1', an: 'Kunde <k@kunde.example>', cc: null, betreff: 'Re: Frage', datum: 'Mon, 21 Dec 2026 10:00:00 +0100', anhaenge: [] });
  assert.equal(path.dirname(sicherung), fs.realpathSync(ordner(dir)));
  assert.equal(fs.readFileSync(sicherung, 'utf8'), ALT_RAW, 'vollständig, dekodiert');
  assert.equal(fs.statSync(sicherung).mode & 0o777, 0o600);
  assert.equal(fs.statSync(ordner(dir)).mode & 0o777, 0o700);
  assert.deepEqual([...new Set(scopesAngefragt(f).map((x) => x[1]))].sort(), [COMPOSE, READONLY].sort());
});

test('--replace passt nicht (bearbeitet, anderer Verlauf, kein Entwurf): Exit 1, nichts geschrieben, nichts gesichert', async (t) => {
  const faelle = {
    'inzwischen bearbeitet (neue ID)': [{ kunde1: kunde(), neu9: entwurf() }, 'alt1', /inzwischen bearbeitet.*nichts geändert.*neu9/],
    'anderer Verlauf': [{ kunde1: kunde(), alt1: entwurf({ thread: 't-2' }) }, 'alt1', /nicht im Verlauf.*nichts geändert/],
    'gesendete Mail': [{ kunde1: kunde(), sent1: kunde({ labels: ['SENT'] }), alt1: entwurf() }, 'sent1', /kein Entwurf; nichts geändert.*alt1/],
    'Entwurf im Papierkorb': [{ kunde1: kunde(), alt1: entwurf({ labels: ['DRAFT', 'TRASH'] }) }, 'alt1', /kein Entwurf; nichts geändert/],
  };
  for (const [name, [mails, id, muster]] of Object.entries(faelle)) {
    const { env, dir } = setup(t);
    const f = google({ mails });
    const r = await call(runMail, [...ANTWORT, '--replace', id], { fetchImpl: f, env });
    assert.equal(r.code, 1, name);
    assert.match(r.err, muster, name);
    assert.doesNotMatch(r.err, /kunde\.example|Frage/, name);
    assert.equal(draftCalls(f).length, 0, name);
    assert.deepEqual(sicherungen(dir), [], name);
  }
});

test('Entwurf wird zwischen Lesen und PUT weitergeschrieben oder ist nicht eindeutig: kein PUT, Sicherung wieder weg', async (t) => {
  const liste = (drafts) => (m, p) => (m === 'GET' && p === 'drafts' ? antwort(200, { drafts }) : undefined);
  const faelle = {
    'neue Nachrichten-ID': [[{ id: 'r-1', message: { id: 'neu9', threadId: 't-1' } }], /kein Entwurf mit dieser Nachrichten-ID.*nichts geändert/],
    'zwei Treffer': [[{ id: 'r-1', message: { id: 'alt1', threadId: 't-1' } }, { id: 'r-2', message: { id: 'alt1', threadId: 't-1' } }], /nicht eindeutig; nichts geändert/],
    'anderer Verlauf': [[{ id: 'r-1', message: { id: 'alt1', threadId: 't-2' } }], /anderen Verlauf; nichts geändert/],
    'Entwurfs-ID ungültig': [[{ id: '../send', message: { id: 'alt1', threadId: 't-1' } }], /nichts geändert/],
  };
  for (const [name, [drafts, muster]] of Object.entries(faelle)) {
    const { env, dir } = setup(t);
    const f = mitEingriff(google({ mails: { kunde1: kunde(), alt1: entwurf() } }), liste(drafts));
    const r = await call(runMail, ERSETZEN, { fetchImpl: f, env });
    assert.equal(r.code, 1, name);
    assert.match(r.err, muster, name);
    assert.equal(draftCalls(f).length, 0, name);
    assert.deepEqual(sicherungen(dir), [], name);
  }
});

test('alter Entwurf mit Anhängen: ohne --attach Abbruch mit Dateinamen, mit --attach ersetzt', async (t) => {
  const { env, ablage } = setup(t);
  fs.writeFileSync(path.join(ablage, 'neu.pdf'), '%PDF-1.4');
  const f = google({ mails: { kunde1: kunde(), alt1: entwurf({ body: MIT_ANHANG }) } });
  const r = await call(runMail, ERSETZEN, { fetchImpl: f, env });
  assert.equal(r.code, 1);
  assert.match(r.err, /Anhänge.*nichts geändert.*angebot\.pdf, \(ohne Namen\)/);
  assert.equal(draftCalls(f).length, 0);
  const s = await call(runMail, [...ERSETZEN, '--attach', path.join(ablage, 'neu.pdf')], { fetchImpl: f, env });
  assert.equal(s.code, 0, s.err);
  assert.deepEqual(s.json.ersetzt.anhaenge, ['angebot.pdf', '(ohne Namen)']);
  assert.match(rawOf(draftCalls(f)[0]), /neu\.pdf/);
});

test('Sicherung scheitert (Ordner ist Link, liegt im Git-Repo, nicht anlegbar, raw leer): Exit 1, kein PUT', async (t) => {
  const faelle = {
    Link: ({ dir }) => { fs.mkdirSync(path.dirname(ordner(dir)), { recursive: true }); fs.mkdirSync(path.join(dir, 'woanders')); fs.symlinkSync(path.join(dir, 'woanders'), ordner(dir)); },
    'Git-Repo': ({ dir }) => { fs.mkdirSync(path.join(dir, '.git')); },
    'nicht anlegbar': ({ dir }) => { fs.writeFileSync(path.join(dir, '.local'), 'Datei'); },
    'raw leer': () => ({ raw: '' }),
    'raw fehlt': () => ({ raw: undefined }),
  };
  for (const [name, stoere] of Object.entries(faelle)) {
    const s = setup(t);
    const f = google({ mails: { kunde1: kunde(), alt1: entwurf(stoere(s) ?? {}) } });
    const r = await call(runMail, ERSETZEN, { fetchImpl: f, env: s.env });
    assert.equal(r.code, 1, name);
    assert.match(r.err, /Sicherung des alten Entwurfs: .*; nichts geändert/, name);
    assert.equal(draftCalls(f).length, 0, name);
  }
});

test('zu offener Sicherungsordner wird auf 700 gesetzt', async (t) => {
  const { env, dir } = setup(t);
  fs.mkdirSync(ordner(dir), { recursive: true, mode: 0o755 });
  const r = await call(runMail, ERSETZEN, { fetchImpl: google({ mails: { kunde1: kunde(), alt1: entwurf() } }), env });
  assert.equal(r.code, 0, r.err);
  assert.equal(fs.statSync(ordner(dir)).mode & 0o777, 0o700);
});

test('PUT unklar (5xx, Abbruch, Antwort ohne passende ID): ein Versuch, Exit 1, „NICHT wiederholen“, Sicherung bleibt und steht in der Meldung', async (t) => {
  const faelle = {
    'API 503': () => antwort(503),
    Abbruch: () => { throw Object.assign(new TypeError('fetch failed'), { cause: { code: 'ECONNRESET' } }); },
    '200 ohne ID': () => antwort(200, {}),
    '200 fremde ID': () => antwort(200, { id: 'r-9', message: { id: 'm' } }),
  };
  for (const [name, put] of Object.entries(faelle)) {
    const { env, dir } = setup(t);
    const f = mitEingriff(google({ mails: { kunde1: kunde(), alt1: entwurf() } }), (m) => {
      if (m !== 'PUT') return undefined;
      f.versuche = (f.versuche ?? 0) + 1;
      return put();
    });
    const r = await call(runMail, ERSETZEN, { fetchImpl: f, env });
    assert.equal(r.code, 1, name);
    assert.match(r.err, /evtl\. ersetzt, im Postfach prüfen, NICHT wiederholen/, name);
    assert.equal(f.versuche, 1, name);
    assert.equal(sicherungen(dir).length, 1, name);
    assert.ok(r.err.includes(sicherungen(dir)[0]), `${name}: Pfad der Sicherung in der Meldung`);
    assert.doesNotMatch(r.err, /^usage|access-mail: Mail-Entwürfe/m, name);
  }
});

test('PUT abgelehnt (4xx): Exit 1, „nichts geändert“, keine Sicherung bleibt liegen', async (t) => {
  const { env, dir } = setup(t);
  const f = mitEingriff(google({ mails: { kunde1: kunde(), alt1: entwurf() } }), (m) => (m === 'PUT' ? antwort(400, { error: { message: 'Invalid' } }) : undefined));
  const r = await call(runMail, ERSETZEN, { fetchImpl: f, env });
  assert.equal(r.code, 1);
  assert.match(r.err, /API 400: Invalid; nichts geändert/);
  assert.deepEqual(sicherungen(dir), []);
});

test('Gegenprobe: zweiter Entwurf im Verlauf oder Verlauf nicht lesbar → Exit 0 (ersetzt ist ersetzt), aber ok:false und ACHTUNG', async (t) => {
  const { env } = setup(t);
  const f = google({ mails: { kunde1: kunde(), alt1: entwurf(), alt2: entwurf({ draftId: 'r-2' }) } });
  const r = await call(runMail, ERSETZEN, { fetchImpl: f, env });
  assert.equal(r.code, 0, r.err);
  assert.equal(r.json.gegenprobe.ok, false);
  assert.deepEqual(r.json.gegenprobe.entwuerfeImVerlauf.sort(), ['alt1n', 'alt2']);
  assert.match(r.json.hinweis, /ACHTUNG/);
  assert.deepEqual(draftCalls(f).map((c) => c.path.split('/').pop()), ['r-1'], 'nur der genannte Entwurf');
  let ersetzt = false;
  const g = mitEingriff(google({ mails: { kunde1: kunde(), alt1: entwurf() } }), (m, p) => {
    if (m === 'PUT') ersetzt = true;
    return ersetzt && p.startsWith('threads/') ? antwort(404, { error: { message: 'weg' } }) : undefined;
  });
  const s = await call(runMail, ERSETZEN, { fetchImpl: g, env: setup(t).env });
  assert.equal(s.code, 0, s.err);
  assert.equal(s.json.gegenprobe.ok, false);
  assert.ok(s.json.gegenprobe.fehler);
  assert.match(s.json.hinweis, /ACHTUNG/);
});

test('Gegenprobe wartet auf eine verzögerte Anzeige (nur Lesen, kein zweites PUT)', async (t) => {
  const { env } = setup(t);
  let nachPut = -1;
  const f = mitEingriff(google({ mails: { kunde1: kunde(), alt1: entwurf() } }), (m, p, q) => {
    if (m === 'PUT') nachPut = 0;
    // erste Lesung nach dem PUT zeigt noch den alten Stand
    if (nachPut >= 0 && p === 'threads/t-1' && q.getAll('metadataHeaders').includes('To') && nachPut++ === 0) return antwort(200, { id: 't-1', messages: [{ id: 'alt1', threadId: 't-1', labelIds: ['DRAFT'], payload: { headers: [] } }] });
    return undefined;
  });
  const r = await call(runMail, ERSETZEN, { fetchImpl: f, env });
  assert.equal(r.code, 0, r.err);
  assert.equal(r.json.gegenprobe.ok, true);
  assert.equal(draftCalls(f).length, 1);
});

test('Sicherheitsmail irgendwo im Verlauf: gesperrt, weder angelegt noch ersetzt', async (t) => {
  for (const argv of [ANTWORT, ERSETZEN]) {
    const { env } = setup(t);
    const f = google({ mails: { kunde1: kunde(), code2: kunde({ labels: ['INBOX', 'Label_S'] }), alt1: entwurf() } });
    const r = await call(runMail, argv, { fetchImpl: f, env });
    assert.equal(r.code, 1);
    assert.match(r.err, /Sicherheitsmail/);
    assert.equal(draftCalls(f).length, 0);
  }
});

// ---------------------------------------------------------------------------------------------------------------
// gmail.js: updateCheckedDraft, resolveDraftId
// ---------------------------------------------------------------------------------------------------------------
function einfach({ profil = 'mail@example.org', seiten = [{ drafts: [{ id: 'r-1', message: { id: 'm-1', threadId: 't-9' } }] }], put = () => antwort(200, { id: 'r-1', message: { id: 'm-2', threadId: 't-9' } }) } = {}) {
  const calls = [];
  const f = async (url, init = {}) => {
    const u = new URL(url);
    calls.push([init.method ?? 'GET', u.pathname.split('/').slice(5).join('/'), Object.fromEntries(u.searchParams)]);
    if (/\/profile$/.test(u.pathname)) return antwort(200, { emailAddress: profil });
    if (init.method === 'PUT') return put();
    return antwort(200, seiten[Number(u.searchParams.get('pageToken') ?? 0)]);
  };
  f.calls = calls;
  return f;
}
const ARG = { token: 'T', expectedMailbox: 'Mail@Example.org', messageId: 'm-1', to: 'k@example.com', subject: 'Re: x', html: '<p>Hallo</p>', reply: { inReplyTo: '<a@b.c>', threadId: 't-9' } };

test('updateCheckedDraft: Profil, Entwurfsliste (nur IDs), dann genau ein PUT', async () => {
  const f = einfach({ seiten: [{ drafts: [{ id: 'r-0', message: { id: 'm-0', threadId: 't-0' } }], nextPageToken: '1' }, { drafts: [{ id: 'r-1', message: { id: 'm-1', threadId: 't-9' } }] }] });
  const r = await gmail.updateCheckedDraft({ ...ARG, fetchImpl: f });
  assert.deepEqual(r, { draftId: 'r-1', messageId: 'm-2', threadId: 't-9', mailbox: 'mail@example.org' });
  assert.deepEqual(f.calls.map((c) => c.slice(0, 2)), [['GET', 'profile'], ['GET', 'drafts'], ['GET', 'drafts'], ['PUT', 'drafts/r-1']]);
  assert.equal(f.calls[1][2].fields, 'drafts(id,message(id,threadId)),nextPageToken');
});

test('updateCheckedDraft: fremdes Postfach, Zeilenumbruch, kaputte Liste, ungültige ID → kein PUT, nichtsGeschrieben', async () => {
  const faelle = [
    [einfach({ profil: 'owner@example.org' }), {}, /gehört zu owner@example\.org.*nichts geändert$/],
    [einfach(), { subject: 'x\r\nBcc: y@z.example' }, /Zeilenumbruch in subject; nichts geändert$/],
    [einfach({ seiten: [{ drafts: 'x' }] }), {}, /ohne Liste; nichts geändert$/],
    [einfach({ seiten: [{ drafts: [{ id: 'r-1' }] }] }), {}, /ohne id; nichts geändert$/],
    [einfach({ seiten: [{}] }), {}, /kein Entwurf mit dieser Nachrichten-ID.*nichts geändert$/],
    [einfach(), { messageId: 'm/1' }, /ungültig; nichts geändert$/],
    [einfach(), { reply: null }, /ungültig; nichts geändert$/],
    [einfach({ seiten: [{ nextPageToken: '0' }] }), {}, /zu viele Entwürfe.*nichts geändert$/],
  ];
  for (const [f, extra, muster] of faelle) {
    await assert.rejects(gmail.updateCheckedDraft({ ...ARG, ...extra, fetchImpl: f }), (e) => muster.test(e.message) && e.nichtsGeschrieben === true, String(muster));
    assert.ok(!f.calls.some((c) => c[0] !== 'GET'), String(muster));
  }
});

test('gmailGet lässt drafts weiter nicht zu (Inhalte von Entwürfen nur über messages/<id> mit Sperre)', async () => {
  const f = einfach();
  for (const p of ['drafts', 'drafts/r-1']) await assert.rejects(gmail.gmailGet({ token: 'T', mailbox: 'me', path: p, fetchImpl: f }), { code: 'GMAIL_PATH_NOT_ALLOWED' });
  assert.equal(f.calls.length, 0);
});

test('Bibliothek: draftMail wirft DraftExistsError (aus access-client/mail exportiert) ohne usage, nichts geschrieben', async (t) => {
  const { dir } = setup(t);
  const mail = await import('../src/mail/draft.js');
  gmail.configureGmailGuard({ blockedLabel: 'agent-no-read', requireLabel: true, blockSecurityContent: true });
  const f = google({ mails: { kunde1: kunde(), alt1: entwurf() } });
  await assert.rejects(mail.draftMail({ keyFile: path.join(dir, 'sa-mail-test.json'), mailbox: `hello@${DOM}`, replyTo: 'kunde1', text: 'x', fetchImpl: f }),
    (e) => e instanceof mail.DraftExistsError && !e.usage && e.entwuerfe[0].nachrichtId === 'alt1');
  assert.equal(draftCalls(f).length, 0);
});
