// access-mail draft --replace ohne --reply-to: ein Entwurf, der eine neue Mail ist und allein in seinem Verlauf liegt
// (v1.14.1). Ohne Netz, alle Daten erfunden. Mit --reply-to: test/access-mail-replace.test.mjs.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { call, COMPOSE, DOM, draftCalls, google, rawOf, READONLY, scopesAngefragt, setup } from './helpers/google-mail-fake.mjs';
import { run as runMail } from '../src/mail/cli.js';
import { lockThread } from '../src/mail/thread-lock.js';
import * as gmail from '../src/gmail.js';

const roh = (t) => Buffer.from(t).toString('base64url');
const ALT_RAW = 'To: k@kunde.example\r\nSubject: Angebot\r\n\r\nAlter Text, ä\r\n';
/** Alleinstehender Entwurf: Nachrichten-ID = Verlaufs-ID, wie Gmail es bei einer neuen Mail anlegt. */
const entwurf = (x = {}) => ({
  labels: ['DRAFT'], headers: { To: 'Kunde <k@kunde.example>', Subject: 'Angebot', Date: 'Mon, 21 Dec 2026 10:00:00 +0100' },
  thread: 'alt1', draftId: 'r-1', raw: roh(ALT_RAW), ...x,
});
const mail = (x = {}) => ({ labels: ['INBOX'], headers: { From: 'Kunde <k@kunde.example>', Subject: 'Angebot', 'Message-ID': '<o@kunde.example>' }, thread: 'alt1', ...x });
const mitBetreff = (betreff, ...rest) => ['draft', '--from', 'hello', '--to', 'k@kunde.example', '--subject', betreff, '--body', 'Neuer Text', '--replace', 'alt1', ...rest];
const ERSETZEN = mitBetreff('Angebot');
const ordner = (dir) => path.join(dir, '.local/state/access-mail/draft-backup');
const sicherungen = (dir) => (fs.existsSync(ordner(dir)) ? fs.readdirSync(ordner(dir)) : []);
const antwort = (status, body = {}) => ({ ok: status < 400, status, json: async () => body });
/** Attrappe mit Eingriff: `vor(method, pfad)` darf statt der echten Antwort eine eigene liefern. */
function mitEingriff(base, vor) {
  const f = async (url, init = {}) => {
    const u = new URL(url);
    const r = u.host === 'gmail.googleapis.com' ? vor(init.method ?? 'GET', decodeURIComponent(u.pathname).split('/').slice(5).join('/'), base) : undefined;
    if (r === undefined) return base(url, init);
    base.log.push({ method: init.method ?? 'GET', url: String(url), host: u.host, path: decodeURIComponent(u.pathname), q: {}, body: init.body });
    return r;
  };
  return Object.assign(f, { log: base.log, mails: base.mails });
}

test('Vorgabe 1: ersetzt ohne --reply-to genau diesen Entwurf, ohne Zitat und Antwort-Kopfzeilen, gesichert, Gegenprobe ok', async (t) => {
  const { env, dir } = setup(t);
  const f = google({ keepThread: true, mails: { alt1: entwurf(), fremd4: entwurf({ thread: 't-2', draftId: 'r-4' }) } });
  const r = await call(runMail, ERSETZEN, { fetchImpl: f, env });
  assert.equal(r.code, 0, r.err);
  const d = draftCalls(f);
  assert.deepEqual(d.map((c) => [c.method, c.path]), [['PUT', `/gmail/v1/users/hello@${DOM}/drafts/r-1`]]);
  const body = JSON.parse(d[0].body);
  assert.deepEqual([body.id, body.message.threadId], ['r-1', 'alt1']);
  assert.doesNotMatch(rawOf(d[0]), /In-Reply-To|References/);
  assert.equal(Buffer.from(rawOf(d[0]).split('\r\n\r\n')[1], 'base64').toString('utf8'), 'Neuer Text');
  assert.match(r.json.hinweis, /Entwurf ersetzt, NICHT gesendet/);
  assert.deepEqual([r.json.entwurfId, r.json.nachrichtId, r.json.verlauf, r.json.zitat], ['r-1', 'alt1n', 'alt1', false]);
  assert.deepEqual(r.json.gegenprobe, { ok: true, entwuerfeImVerlauf: ['alt1n'], inhaltGleich: true });
  assert.equal(r.json.ersetzt.nachrichtId, 'alt1');
  assert.equal(fs.readFileSync(r.json.ersetzt.sicherung, 'utf8'), ALT_RAW);
  assert.equal(sicherungen(dir).length, 1);
  assert.deepEqual([...new Set(scopesAngefragt(f).map((x) => x[1]))].sort(), [COMPOSE, READONLY].sort());
});

test('Vorgabe 1: ohne --to oder --subject, mit --to ohne Adresse oder ungültiger ID: Exit 2 ohne jeden Netzzugriff', async (t) => {
  const { env, dir } = setup(t);
  const f = google({ mails: { alt1: entwurf() } });
  const rest = ['--body', 'b', '--replace', 'alt1'];
  const faelle = {
    'ohne --to': ['draft', '--from', 'hello', '--subject', 's', ...rest], 'ohne --subject': ['draft', '--from', 'hello', '--to', 'k@kunde.example', ...rest],
    '--subject leer': mitBetreff(''), '--to ohne Adresse': ['draft', '--from', 'hello', '--to', ',', '--subject', 's', ...rest],
    'ID ungültig': [...ERSETZEN.slice(0, -1), '../send'], 'ID leer': [...ERSETZEN.slice(0, -2), '--replace='],
  };
  for (const [name, argv] of Object.entries(faelle)) {
    assert.equal((await call(runMail, argv, { fetchImpl: f, env })).code, 2, name);
    assert.equal(f.log.length, 0, name);
  }
  const { draftMail } = await import('../src/mail/draft.js');
  for (const o of [{ subject: 's' }, { to: 'k@kunde.example' }, { to: [], subject: 's' }]) {
    await assert.rejects(draftMail({ keyFile: path.join(dir, 'sa-mail-test.json'), mailbox: `hello@${DOM}`, text: 'x', replace: 'alt1', ...o, fetchImpl: f }), (e) => e.usage === true);
  }
  assert.equal(f.log.length, 0);
  // Ausgangsmail = alter Entwurf: weiter Exit 2, die Meldung nennt den Weg ohne --reply-to
  const g = await call(runMail, ['draft', '--from', 'hello', '--reply-to', 'alt1', '--body', 'b', '--replace', 'alt1'], { fetchImpl: f, env });
  assert.equal(g.code, 2);
  assert.match(g.err.split('\n')[0], /dieselbe Nachricht.*ohne/);
  assert.equal(f.log.length, 0);
});

test('Vorgabe 2: liegt im Verlauf noch irgendeine Nachricht, bleibt alles unverändert; die Meldung nennt den Grund', async (t) => {
  const faelle = {
    'empfangene Mail': [{ kunde1: mail() }, /--reply-to.*kunde1/],
    'gesendete Mail': [{ sent1: mail({ labels: ['SENT'] }) }, /--reply-to.*sent1/],
    'Mail im Papierkorb': [{ weg1: mail({ labels: ['TRASH'] }) }, /--reply-to.*weg1/],
    'zweiter Entwurf': [{ alt2: entwurf({ draftId: 'r-2' }) }, /weiterer Entwurf.*alt2/],
    'zweiter Entwurf im Papierkorb': [{ alt2: entwurf({ draftId: undefined, labels: ['DRAFT', 'TRASH'] }) }, /alt2/],
    'Mail und zweiter Entwurf': [{ kunde1: mail(), alt2: entwurf({ draftId: 'r-2' }) }, /alt2/],
  };
  for (const [name, [dazu, muster]] of Object.entries(faelle)) {
    const { env, dir } = setup(t);
    const f = google({ mails: { ...dazu, alt1: entwurf() } });
    const r = await call(runMail, ERSETZEN, { fetchImpl: f, env });
    assert.equal(r.code, 1, name);
    const zeile = r.err.split('\n')[0];
    assert.match(zeile, /nicht allein im Verlauf.*nichts geändert/, name);
    assert.match(zeile, muster, name);
    assert.doesNotMatch(r.err, /kunde\.example|Angebot/, name);
    assert.equal(draftCalls(f).length, 0, name);
    assert.deepEqual(sicherungen(dir), [], name);
  }
});

test('trägt der alleinstehende Entwurf Antwort-Kopfzeilen (Ausgangsmail gelöscht), bleibt er unverändert', async (t) => {
  for (const name of ['In-Reply-To', 'References', 'in-reply-to']) {
    const { env, dir } = setup(t);
    const alt = entwurf();
    const f = google({ keepThread: true, mails: { alt1: { ...alt, headers: { ...alt.headers, [name]: '<o@kunde.example>' } } } });
    const r = await call(runMail, ERSETZEN, { fetchImpl: f, env });
    assert.equal(r.code, 1, name);
    assert.match(r.err.split('\n')[0], /ist eine Antwort.*nichts geändert.*in Gmail bearbeiten/, name);
    assert.doesNotMatch(r.err, /kunde\.example/, name);
    assert.equal(draftCalls(f).length, 0, name);
    assert.deepEqual(sicherungen(dir), [], name);
  }
});

test('Vorgabe 2: der Verlauf wird über den Wächter gelesen: Sicherheitsmail → gesperrt, kein PUT', async (t) => {
  for (const mails of [{ alt1: entwurf({ labels: ['DRAFT', 'Label_S'] }) }, { alt1: entwurf(), code2: mail({ labels: ['INBOX', 'Label_S'] }) }]) {
    const f = google({ mails });
    const r = await call(runMail, ERSETZEN, { fetchImpl: f, env: setup(t).env });
    assert.equal(r.code, 1);
    assert.match(r.err, /Sicherheitsmail/);
    assert.equal(draftCalls(f).length, 0);
  }
});

test('Vorgabe 3: kein Entwurf, im Papierkorb, neue ID, Anhänge, Cc, Bcc, fremder Absender: Exit 1, nichts geändert, nichts gesichert', async (t) => {
  const kopf = (h) => ({ alt1: entwurf({ headers: { ...entwurf().headers, ...h } }) });
  const anhang = { mimeType: 'multipart/mixed', parts: [{ mimeType: 'application/pdf', filename: 'angebot.pdf', headers: [], body: { attachmentId: 'a1', size: 9 } }] };
  const faelle = {
    'gesendete Mail': [{ alt1: mail({ labels: ['SENT'] }) }, /kein Entwurf.*nichts geändert/],
    Papierkorb: [{ alt1: entwurf({ labels: ['DRAFT', 'TRASH'] }) }, /kein Entwurf.*nichts geändert/],
    'neue ID': [{ neu9: entwurf() }, /inzwischen bearbeitet.*nichts geändert/],
    Anhang: [{ alt1: entwurf({ body: anhang }) }, /Anhänge.*nichts geändert.*angebot\.pdf/],
    Cc: [kopf({ Cc: 'c@kunde.example' }), /Cc.*nichts geändert/, 'cc'],
    Bcc: [kopf({ Bcc: 'd@kunde.example' }), /Bcc.*nichts geändert/, 'bcc'],
    Absender: [kopf({ From: `Shop <mail@${DOM}>` }), /Absender.*nichts geändert/, 'from'],
    'Sicherung unvollständig': [{ alt1: entwurf({ raw: '' }) }, /Sicherung des alten Entwurfs: .*nichts geändert/],
  };
  for (const [name, [mails, muster, feld]] of Object.entries(faelle)) {
    const { env, dir } = setup(t);
    const f = google({ mails });
    const r = await call(runMail, ERSETZEN, { fetchImpl: f, env });
    assert.equal(r.code, 1, name);
    assert.match(r.err, muster, name);
    if (feld) assert.deepEqual(r.json.abweichungen.map((a) => a.feld), [feld], name);
    assert.equal(draftCalls(f).length, 0, name);
    assert.deepEqual(sicherungen(dir), [], name);
  }
});

test('Vorgabe 3: --attach, --cc und --cc \'\' entscheiden bewusst wie mit --reply-to', async (t) => {
  const anhang = { mimeType: 'multipart/mixed', parts: [{ mimeType: 'application/pdf', filename: 'alt.pdf', headers: [], body: { attachmentId: 'a1', size: 9 } }] };
  for (const [x, extra] of [
    [{ body: anhang }, (ablage) => ['--attach', path.join(ablage, 'neu.pdf')]],
    [{ headers: { ...entwurf().headers, Cc: 'c@kunde.example' } }, () => ['--cc', 'e@kunde.example']],
    [{ headers: { ...entwurf().headers, Cc: 'c@kunde.example' } }, () => ['--cc', '']],
  ]) {
    const { env, ablage } = setup(t);
    fs.writeFileSync(path.join(ablage, 'neu.pdf'), '%PDF-1.4');
    const r = await call(runMail, [...ERSETZEN, ...extra(ablage)], { fetchImpl: google({ keepThread: true, mails: { alt1: entwurf(x) } }), env });
    assert.equal(r.code, 0, r.err);
    assert.equal(r.json.gegenprobe.ok, true);
  }
});

test('Vorgabe 3: Sperre je Postfach und Verlauf; Inhalt kurz vor dem PUT geändert: kein PUT, Sicherung wieder weg', async (t) => {
  const { env, dir } = setup(t);
  const f = google({ mails: { alt1: entwurf() } });
  const frei = await lockThread({ mailbox: `hello@${DOM}`, threadId: 'alt1' });
  try {
    const r = await call(runMail, ERSETZEN, { fetchImpl: f, env });
    assert.equal(r.code, 1);
    assert.match(r.err, /anderer Aufruf.*nichts geschrieben/);
  } finally { await frei(); }
  const g = mitEingriff(f, (m, p) => {
    if (m === 'GET' && p === 'drafts') f.mails.alt1 = entwurf({ raw: roh(`${ALT_RAW}von Hand`) });
    return undefined;
  });
  const s = await call(runMail, ERSETZEN, { fetchImpl: g, env });
  assert.equal(s.code, 1);
  assert.match(s.err, /seit dem Lesen geändert.*nichts geändert/);
  assert.equal(draftCalls(f).length, 0);
  assert.deepEqual(sicherungen(dir), []);
});

test('Vorgabe 3: PUT unklar → Exit 1, NICHT wiederholen, Sicherung bleibt; abgelehnt (4xx) → nichts geändert, keine Sicherung', async (t) => {
  const faelle = {
    'API 503': [antwort(503), true], '200 ohne ID': [antwort(200, {}), true], 'fremde Entwurfs-ID': [antwort(200, { id: 'r-9', message: { id: 'm', threadId: 'alt1' } }), true],
    'ohne Verlauf': [antwort(200, { id: 'r-1', message: { id: 'm' } }), true], 'Verlauf ungültig': [antwort(200, { id: 'r-1', message: { id: 'm', threadId: '../x' } }), true],
    'API 400': [antwort(400, { error: { message: 'Invalid' } }), false],
  };
  for (const [name, [put, unklar]] of Object.entries(faelle)) {
    const { env, dir } = setup(t);
    const f = mitEingriff(google({ mails: { alt1: entwurf() } }), (m) => (m === 'PUT' ? put : undefined));
    const r = await call(runMail, ERSETZEN, { fetchImpl: f, env });
    assert.equal(r.code, 1, name);
    assert.match(r.err, unklar ? /evtl\. ersetzt.*NICHT wiederholen/ : /API 400: Invalid; nichts geändert/, name);
    assert.equal(draftCalls(f).length, 1, name);
    assert.equal(sicherungen(dir).length, unklar ? 1 : 0, name);
  }
});

test('Vorgabe 4: anderer Verlauf in der PUT-Antwort ist kein Alarm: Gegenprobe dort, alte Nachricht nicht mehr als Entwurf', async (t) => {
  const { env } = setup(t);
  const f = google({ mails: { alt1: entwurf() } });
  const r = await call(runMail, mitBetreff('Neues Angebot'), { fetchImpl: f, env });
  assert.equal(r.code, 0, r.err);
  assert.equal(draftCalls(f).length, 1);
  assert.deepEqual([r.json.nachrichtId, r.json.verlauf, r.json.betreff], ['alt1n', 't-neu-alt1n', 'Neues Angebot']);
  assert.deepEqual(r.json.gegenprobe, { ok: true, entwuerfeImVerlauf: ['alt1n'], inhaltGleich: true, alterEntwurfWeg: true });
  const nach = f.log.slice(f.log.findIndex((c) => c.method === 'PUT') + 1).map((c) => c.path.split('/').slice(5).join('/'));
  assert.ok(nach.includes('threads/t-neu-alt1n') && nach.includes('messages/alt1'), 'neuer Verlauf und alte Nachricht gelesen');
});

test('Vorgabe 4: gleiche Nachrichten-ID in neuem Verlauf: der Inhalt entscheidet', async (t) => {
  const text = (x) => ({ mimeType: 'text/plain', filename: '', headers: [{ name: 'Content-Type', value: 'text/plain; charset="UTF-8"' }], body: { size: x.length, data: roh(x) } });
  for (const [inhalt, code] of [['Neuer Text', 0], ['Alter Text', 1]]) {
    const f = mitEingriff(google({ mails: { alt1: entwurf() } }), (m, p, base) => {
      if (m !== 'PUT') return undefined;
      base.mails.alt1 = entwurf({ thread: 't-9', body: text(inhalt) });
      return antwort(200, { id: 'r-1', message: { id: 'alt1', threadId: 't-9' } });
    });
    const r = await call(runMail, ERSETZEN, { fetchImpl: f, env: setup(t).env });
    assert.equal(r.code, code, r.err);
    assert.equal(r.json.gegenprobe.inhaltGleich, code === 0);
  }
});

test('Vorgabe 4: alter Entwurf liegt noch da, nicht prüfbar oder neuer Inhalt falsch: Exit 1, NICHT wiederholen; im Papierkorb zählt er nicht', async (t) => {
  const nachPut = (tu) => {
    let ersetzt = false;
    return (m, p, base) => {
      if (m === 'PUT') { ersetzt = true; return undefined; }
      return ersetzt ? tu(p, base) : undefined;
    };
  };
  const faelle = {
    'alter Entwurf liegt noch da': [nachPut((p, b) => { b.mails.alt1 = entwurf(); }), 1, /alte Fassung liegt noch als Entwurf/],
    'alte Nachricht nicht prüfbar': [nachPut((p) => (p === 'messages/alt1' ? antwort(429, { error: { message: 'Rate' } }) : undefined)), 1, /nicht lesbar: .*429/],
    'neuer Verlauf nicht lesbar': [nachPut((p) => (p.startsWith('threads/') ? antwort(404, { error: { message: 'weg' } }) : undefined)), 1, /nicht lesbar: .*404/],
    'anderer Inhalt': [nachPut((p, b) => { b.mails.alt1n.headers = { ...b.mails.alt1n.headers, To: 'x@fremd.example' }; }), 1, /Inhalt im Postfach weicht ab/],
    'alte Nachricht im Papierkorb': [nachPut((p, b) => { b.mails.alt1 = entwurf({ labels: ['DRAFT', 'TRASH'], draftId: undefined }); }), 0],
  };
  for (const [name, [vor, code, muster]] of Object.entries(faelle)) {
    const { env, dir } = setup(t);
    const f = mitEingriff(google({ mails: { alt1: entwurf() } }), vor);
    const r = await call(runMail, ERSETZEN, { fetchImpl: f, env });
    assert.equal(r.code, code, `${name}: ${r.err}`);
    assert.equal(draftCalls(f).length, 1, name);
    assert.equal(sicherungen(dir).length, 1, name);
    assert.equal(r.json.gegenprobe.ok, code === 0, name);
    if (!code) continue;
    assert.match(r.err, muster, name);
    assert.match(r.err, /NICHT wiederholen, erst im Postfach nachsehen/, name);
    assert.ok(r.err.includes(sicherungen(dir)[0]), name);
    assert.equal(r.json.verlauf, 't-neu-alt1n', `${name}: Verlauf, in dem der neue Entwurf liegt`);
  }
});

test('Vorgabe 4: updateCheckedDraft lässt einen anderen Verlauf nur mit standaloneThreadId zu, nie zusammen mit reply', async () => {
  const ROH = roh('To: k@example.com\r\n\r\nalt');
  const f = async (url, init = {}) => {
    const p = new URL(url).pathname;
    if (/\/profile$/.test(p)) return antwort(200, { emailAddress: 'mail@example.org' });
    if (init.method === 'PUT') { f.put = JSON.parse(init.body); return antwort(200, { id: 'r-1', message: { id: 'm-2', threadId: 't-neu' } }); }
    if (/\/drafts\/r-1$/.test(p)) return antwort(200, { id: 'r-1', message: { id: 'm-1', threadId: 't-9', labelIds: ['DRAFT'], raw: ROH } });
    return antwort(200, { drafts: [{ id: 'r-1', message: { id: 'm-1', threadId: 't-9' } }] });
  };
  const arg = { token: 'T', expectedMailbox: 'mail@example.org', messageId: 'm-1', previousRaw: ROH, to: 'k@example.com', subject: 'x', text: 'Hallo', fetchImpl: f };
  assert.deepEqual(await gmail.updateCheckedDraft({ ...arg, standaloneThreadId: 't-9' }), { draftId: 'r-1', messageId: 'm-2', threadId: 't-neu', mailbox: 'mail@example.org' });
  assert.equal(f.put.message.threadId, 't-9');
  await assert.rejects(gmail.updateCheckedDraft({ ...arg, reply: { inReplyTo: '<a@b.c>', threadId: 't-9' } }), /Verlauf; Entwurf evtl\. ersetzt.*NICHT wiederholen/);
  f.put = null;
  await assert.rejects(gmail.updateCheckedDraft({ ...arg, reply: { threadId: 't-9' }, standaloneThreadId: 't-9' }), (e) => e.nichtsGeschrieben === true && /nichts geändert$/.test(e.message));
  assert.equal(f.put, null);
});

test('Vorgabe 5: ohne --replace legt eine neue Mail weiter einen Entwurf an, ohne etwas zu lesen', async (t) => {
  const f = google({ mails: { alt1: entwurf() } });
  const r = await call(runMail, ERSETZEN.slice(0, -2), { fetchImpl: f, env: setup(t).env });
  assert.equal(r.code, 0, r.err);
  assert.deepEqual(draftCalls(f).map((c) => c.method), ['POST']);
  assert.equal(JSON.parse(draftCalls(f)[0].body).message.threadId, undefined);
  assert.deepEqual([...new Set(scopesAngefragt(f).map((x) => x[1]))], [COMPOSE]);
  assert.ok(!('ersetzt' in r.json) && !('gegenprobe' in r.json));
});

test('Codex PR 24, 1: Antwort ohne Antwort-Kopfzeilen (Ausgangsmail ohne Message-ID) an Betreff oder Zitat erkannt, auch selbst angelegt', async (t) => {
  const b = (s) => ({ size: s.length, data: roh(s) });
  const alt = entwurf();
  const faelle = {
    'Betreff Re:': { headers: { ...alt.headers, Subject: 'Re: Angebot' } },
    'Betreff AW:': { headers: { ...alt.headers, Subject: 'AW: Angebot' } },
    'Zitat im HTML': { body: { mimeType: 'text/html', body: b('<p>Hallo</p><div class="gmail_quote">alt</div>') } },
    'Zitat im Klartext': { body: { mimeType: 'text/plain', body: b('Hallo\n\nAm Montag schrieb Kunde:\n> alt') } },
  };
  for (const [name, x] of Object.entries(faelle)) {
    const { env, dir } = setup(t);
    const f = google({ keepThread: true, mails: { alt1: entwurf(x) } });
    const r = await call(runMail, ERSETZEN, { fetchImpl: f, env });
    assert.equal(r.code, 1, name);
    assert.match(r.err, /ist eine Antwort.*nichts geändert/, name);
    assert.equal(draftCalls(f).length, 0, name);
    assert.deepEqual(sicherungen(dir), [], name);
  }
  // Der gemeldete Ablauf: selbst angelegte Antwort auf eine Mail ohne Message-ID, danach --replace ohne --reply-to
  const { env } = setup(t);
  const kunde = { labels: ['INBOX'], thread: 't-1', headers: { From: 'k@kunde.example', Subject: 'Frage' }, body: { mimeType: 'text/plain', body: b('Wann kommt es?') } };
  const f = google({ mails: { kunde1: kunde } });
  const a = await call(runMail, ['draft', '--from', 'hello', '--reply-to', 'kunde1', '--body', 'Morgen'], { fetchImpl: f, env });
  assert.equal(a.code, 0, a.err);
  const r = await call(runMail, ['draft', '--from', 'hello', '--to', 'k@kunde.example', '--subject', 'Frage', '--body', 'Neu', '--replace', a.json.nachrichtId], { fetchImpl: f, env });
  assert.equal(r.code, 1);
  assert.equal(draftCalls(f).filter((c) => c.method === 'PUT').length, 0);
});

test('Codex PR 24, 2: kommt während der Prüfung eine Mail in den Verlauf, wird nicht ersetzt', async (t) => {
  const { env, dir } = setup(t);
  const f = mitEingriff(google({ keepThread: true, mails: { alt1: entwurf() } }), (m, p) => {
    if (m === 'GET' && p === 'drafts') f.mails.kunde1 = mail();
    return undefined;
  });
  const r = await call(runMail, ERSETZEN, { fetchImpl: f, env });
  assert.equal(r.code, 1);
  assert.match(r.err, /nicht allein im Verlauf.*nichts geändert/);
  assert.equal(draftCalls(f).length, 0);
  assert.deepEqual(sicherungen(dir), []);
});

test('Codex PR 24, 3: geprüft wird die Fassung, die gesichert und verglichen wird; unvollständige Antwort bricht ab', async (t) => {
  const alsAntwort = roh(ALT_RAW.replace('Subject:', 'In-Reply-To: <o@kunde.example>\r\nSubject:'));
  const kopf = { id: 'alt1', threadId: 'alt1', labelIds: ['DRAFT'] };
  const faelle = {
    // beim k-ten Abruf wird der Entwurf unter derselben ID zur Antwort, egal zwischen welchen beiden Schritten
    ...Object.fromEntries([1, 2, 3, 4, 5, 6].map((k) => [`Antwort ab Abruf ${k}`, (f) => { let n = 0; return (m, p) => { if (m === 'GET' && p === 'messages/alt1' && (n += 1) === k) f().mails.alt1 = entwurf({ raw: alsAntwort }); return undefined; }; }])),
    'full ohne payload': () => { let n = 0; return (m, p, base) => {
      if (m !== 'GET' || p !== 'messages/alt1') return undefined;
      n += 1;
      base.mails.alt1.raw = alsAntwort;
      return n === 1 ? undefined : antwort(200, { ...kopf, raw: alsAntwort });
    }; },
  };
  for (const [name, bau] of Object.entries(faelle)) {
    const { env, dir } = setup(t);
    let f = null;
    f = mitEingriff(google({ keepThread: true, mails: { alt1: entwurf() } }), bau(() => f));
    const r = await call(runMail, ERSETZEN, { fetchImpl: f, env });
    assert.equal(r.code, 1, name);
    assert.match(r.err, /nichts (geändert|gelesen)/, name);
    assert.equal(draftCalls(f).length, 0, name);
    assert.deepEqual(sicherungen(dir), [], name);
  }
});

test('Codex PR 24, 4: unlesbare Labels sind kein Beleg, dass der alte Entwurf weg ist; Verlaufs-ID muss Text sein', async (t) => {
  const { env, dir } = setup(t);
  let put = false;
  const f = mitEingriff(google({ mails: { alt1: entwurf() } }), (m, p) => {
    if (m === 'PUT') put = true;
    if (!put || m !== 'GET' || p !== 'messages/alt1') return undefined;
    return antwort(200, { id: 'alt1', threadId: 'alt1', labelIds: null, payload: { headers: [] } });
  });
  const r = await call(runMail, ERSETZEN, { fetchImpl: f, env });
  assert.equal(r.code, 1);
  assert.match(r.err, /NICHT wiederholen/);
  assert.equal(sicherungen(dir).length, 1);

  for (const threadId of [true, 42, ['t-neu'], null]) {
    const h = async (url, init = {}) => {
      const p = decodeURIComponent(new URL(url).pathname).split('/').slice(5).join('/');
      if (p === 'profile') return antwort(200, { emailAddress: 'a@x.example' });
      if (init.method === 'PUT') return antwort(200, { id: 'r-1', message: { id: 'n1', threadId } });
      if (p === 'drafts') return antwort(200, { drafts: [{ id: 'r-1', message: { id: 'alt1', threadId: 'alt1' } }] });
      return antwort(200, { id: 'r-1', message: { id: 'alt1', threadId: 'alt1', labelIds: ['DRAFT'], raw: roh(ALT_RAW) } });
    };
    await assert.rejects(gmail.updateCheckedDraft({ token: 'x', expectedMailbox: 'a@x.example', messageId: 'alt1', previousRaw: roh(ALT_RAW), to: 'k@kunde.example', subject: 's', text: 't', standaloneThreadId: 'alt1', fetchImpl: h }), /NICHT wiederholen/, String(threadId));
  }
});
