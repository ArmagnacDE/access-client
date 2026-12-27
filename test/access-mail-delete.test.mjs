// access-mail draft-delete: Entwürfe löschen, Probelauf als Standard (Sascha 22.12.2026, Thema 139: „lösche die alte, die
// nicht mehr relevant ist. falls du grad nicht löschen kannst, sorge dafür dass das geht“). Mehrere in einem Aufruf,
// jeder mit dem Stand aus dem Probelauf. Ohne Netz, alle Daten erfunden.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { call, COMPOSE, DOM, draftCalls, google, KONFIG, READONLY, scopesAngefragt, setup } from './helpers/google-mail-fake.mjs';
import { run as runMail } from '../src/mail/cli.js';
import { DELETE_MAX } from '../src/mail/delete.js';
import * as gmail from '../src/gmail.js';

const FROM = `hello@${DOM}`;
const mime = (text, betreff = 'Re: Frage') => `To: Kunde <k@kunde.example>\r\nSubject: ${betreff}\r\nDate: Mon, 21 Dec 2026 10:00:00 +0100\r\n\r\n${text}\r\n`;
const b64 = (s) => Buffer.from(s).toString('base64url');
const hash = (s) => createHash('sha256').update(s).digest('hex').slice(0, 12);
const kunde = (x = {}) => ({ labels: ['INBOX'], headers: { From: 'Kunde <k@kunde.example>', Subject: 'Frage' }, thread: 't-1', ...x });
/** Entwurf Nr. n: Nachricht alt<n>, Entwurf r-<n>, Verlauf t-<n>. */
const entwurf = (n = 1, x = {}) => ({
  labels: ['DRAFT'], headers: { To: 'Kunde <k@kunde.example>', Subject: 'Re: Frage', Date: 'Mon, 21 Dec 2026 10:00:00 +0100' },
  internalDate: '1797843600000', thread: `t-${n}`, draftId: `r-${n}`, raw: b64(mime(`Alter Text ${n}`)), ...x,
});
/** Drei Entwürfe in drei Verläufen, im ersten auch die Kundenmail. */
const drei = (x = {}) => ({ kunde1: kunde(), alt1: entwurf(1), alt2: entwurf(2), alt3: entwurf(3), ...x });
const stand = (n) => `r-${n}@alt${n}.${hash(mime(`Alter Text ${n}`))}`;
const PROBE = ['draft-delete', '--from', 'hello', '--message', 'alt1'];
const loeschen = (...n) => ['draft-delete', '--from', FROM, ...n.flatMap((x) => ['--draft', typeof x === 'number' ? stand(x) : x]), '--delete'];
const ordner = (dir) => path.join(dir, '.local/state/access-mail/draft-backup');
const sicherungen = (dir) => (fs.existsSync(ordner(dir)) ? fs.readdirSync(ordner(dir)) : []);
const antwort = (status, body = {}) => ({ ok: status < 400, status, json: async () => body });
/** Antwort eines Proxys statt Gmail: HTML, also kein JSON. */
const html = (status) => ({ ok: status < 400, status, json: async () => { throw new SyntaxError('Unexpected token <'); } });
const NICHT_DA = { error: { code: 404, message: 'Requested entity was not found.', errors: [{ domain: 'global', reason: 'notFound' }], status: 'NOT_FOUND' } };
const abbruch = () => { throw Object.assign(new TypeError('fetch failed'), { cause: { code: 'ECONNRESET' } }); };
const status = (r) => r.json.entwuerfe.map((e) => e.status);
const geloescht = (f) => draftCalls(f).map((c) => `${c.method} ${c.path.split('/').slice(5).join('/')}`);
/** Attrappe mit Eingriff: `vor(method, pfad, url)` darf eine eigene Antwort liefern (oder werfen). */
function mitEingriff(base, vor) {
  const f = async (url, init = {}) => {
    const u = new URL(url);
    const r = u.host === 'gmail.googleapis.com' ? await vor(init.method ?? 'GET', decodeURIComponent(u.pathname).split('/').slice(5).join('/'), u) : undefined;
    return r === undefined ? base(url, init) : r;
  };
  f.log = base.log;
  f.mails = base.mails;
  return f;
}
const ohneMailinhalt = (r, name) => assert.doesNotMatch(`${r.err}${JSON.stringify((r.json?.entwuerfe ?? []).map((e) => e.grund))}`, /kunde\.example|Frage|Alter Text/, `${name}: keine Mailinhalte in Meldungen`);

test('Probelauf, mehrere Entwürfe: Empfänger, Betreff, Änderungsstand je Entwurf und der fertige Löschbefehl; nichts gelöscht, nichts gesichert', async (t) => {
  const { env, dir } = setup(t);
  const f = google({ mails: drei() });
  const r = await call(runMail, [...PROBE, '--message', 'alt2'], { fetchImpl: f, env });
  assert.equal(r.code, 0, r.err);
  assert.equal(draftCalls(f).length, 0);
  assert.deepEqual(sicherungen(dir), []);
  assert.deepEqual([r.json.probelauf, r.json.postfach, r.json.geloescht], [true, FROM, 0]);
  assert.deepEqual(r.json.entwuerfe[0], {
    entwurfId: 'r-1', nachrichtId: 'alt1', stand: stand(1), status: 'nicht gelöscht', an: 'Kunde <k@kunde.example>', cc: null, betreff: 'Re: Frage',
    datum: 'Mon, 21 Dec 2026 10:00:00 +0100', geaendert: '2026-12-21T09:00:00.000Z',
  });
  assert.equal(r.json.loeschbefehl, `access-mail ${loeschen(1, 2).join(' ')}`);
  assert.equal(Object.keys(r.json).at(-1), 'loeschbefehl', 'steht am Ende');
  assert.match(r.json.hinweis, /Probelauf.*nichts gelöscht/);
  // Der ausgegebene Befehl läuft genau so, wie er dasteht.
  const r2 = await call(runMail, r.json.loeschbefehl.split(' ').slice(1), { fetchImpl: f, env });
  assert.equal(r2.code, 0, r2.err);
  assert.deepEqual(geloescht(f), ['DELETE drafts/r-1', 'DELETE drafts/r-2']);
});

test('mehrere Entwürfe mit --delete: je genau ein DELETE, vorher alle gesichert, übrige bleiben, Gegenprobe ok, kein weiterer Scope', async (t) => {
  const { env, dir } = setup(t);
  const base = google({ mails: drei({ alt4: entwurf(4, { thread: 't-1' }) }) });
  let beimErsten = null;
  const f = mitEingriff(base, (m) => { if (m === 'DELETE') beimErsten ??= sicherungen(dir).length; return undefined; });
  const r = await call(runMail, loeschen(1, 3), { fetchImpl: f, env });
  assert.equal(r.code, 0, r.err);
  assert.deepEqual(geloescht(f), ['DELETE drafts/r-1', 'DELETE drafts/r-3']);
  assert.equal(beimErsten, 2, 'alle Sicherungen vor dem ersten DELETE');
  assert.deepEqual([r.json.probelauf, r.json.geloescht, r.json.nichtGeloescht, r.json.unklar], [false, 2, 0, 0]);
  assert.deepEqual(status(r), ['gelöscht', 'gelöscht']);
  assert.match(r.json.hinweis, /endgültig gelöscht/);
  assert.deepEqual(r.json.gegenprobe, { ok: true, verlaeufe: [
    { verlauf: 't-1', ok: true, entwuerfeWeg: true, uebrigeVorher: 2, uebrigeNachher: 2 },
    { verlauf: 't-3', ok: true, entwuerfeWeg: true, uebrigeVorher: 0, uebrigeNachher: 0 },
  ] });
  assert.equal(fs.readFileSync(r.json.entwuerfe[1].sicherung, 'utf8'), mime('Alter Text 3'));
  assert.equal(fs.statSync(r.json.entwuerfe[1].sicherung).mode & 0o777, 0o600);
  assert.equal(fs.statSync(ordner(dir)).mode & 0o777, 0o700);
  assert.deepEqual([...new Set(scopesAngefragt(f).map((x) => x[1]))].sort(), [COMPOSE, READONLY].sort());
});

test('zwei Entwürfe im selben Verlauf in einem Aufruf: beide weg, Gegenprobe je Verlauf einmal', async (t) => {
  const { env } = setup(t);
  const r = await call(runMail, loeschen(1, 2), { fetchImpl: google({ mails: drei({ alt2: entwurf(2, { thread: 't-1' }) }) }), env });
  assert.equal(r.code, 0, r.err);
  assert.deepEqual(r.json.gegenprobe, { ok: true, verlaeufe: [{ verlauf: 't-1', ok: true, entwuerfeWeg: true, uebrigeVorher: 1, uebrigeNachher: 1 }] });
});

test('nur Entwürfe: eine ausdrücklich genannte gesendete oder empfangene Nachricht wird abgelehnt, auch neben echten Entwürfen', async (t) => {
  const labels = { empfangen: ['INBOX'], 'gelesen, archiviert': [], gesendet: ['SENT'], 'an uns selbst': ['SENT', 'INBOX'], Papierkorb: ['TRASH'], Spam: ['SPAM'] };
  for (const [name, l] of Object.entries(labels)) {
    // Die Nachricht liegt im Verlauf des echten Entwurfs r-1; genannt wird sie mit richtigem Abdruck und dessen Entwurfs-ID oder einer eigenen
    const mails = () => drei({ echt: kunde({ labels: l, raw: b64(mime('Echte Mail')) }) });
    for (const id of ['r-1', 'r-7', 'echt']) {
      const d = `${id}@echt.${hash(mime('Echte Mail'))}`;
      for (const argv of [loeschen(d), loeschen(2, d, 3)]) {
        const { env, dir } = setup(t);
        const f = google({ mails: mails() });
        const vorher = Object.keys(f.mails).sort();
        const r = await call(runMail, argv, { fetchImpl: f, env });
        assert.equal(r.code, 4, `${name} ${id}: ${r.err}`);
        assert.match(r.json.entwuerfe.find((e) => e.nachrichtId === 'echt').grund, /kein Entwurf/, `${name} ${id}`);
        assert.equal(draftCalls(f).length, 0, `${name} ${id}`);
        assert.deepEqual(Object.keys(f.mails).sort(), vorher, `${name} ${id}: alles noch da`);
        assert.deepEqual(sicherungen(dir), [], `${name} ${id}`);
      }
    }
    const { env } = setup(t);
    const f = google({ mails: mails() });
    const r = await call(runMail, ['draft-delete', '--from', 'hello', '--message', 'echt'], { fetchImpl: f, env });
    assert.equal(r.code, 4, `Probelauf ${name}`);
    assert.match(r.json.entwuerfe[0].grund, /kein Entwurf/, `Probelauf ${name}`);
    assert.equal(r.json.loeschbefehl, undefined, `Probelauf ${name}`);
  }
});

test('nur die genannten Entwürfe verschwinden: danach fehlt im Postfach genau das Genannte, einzig Aufruf ist DELETE auf deren Entwurfs-ID', async (t) => {
  const { env } = setup(t);
  const f = google({ mails: drei({ gesendet1: kunde({ labels: ['SENT'] }), alt4: entwurf(4, { thread: 't-1' }), alt5: entwurf(5), alt6: entwurf(6) }) });
  const vorher = Object.keys(f.mails).filter((k) => f.mails[k]);
  const r = await call(runMail, loeschen(1, 3, 5), { fetchImpl: f, env });
  assert.equal(r.code, 0, r.err);
  assert.deepEqual(geloescht(f), ['DELETE drafts/r-1', 'DELETE drafts/r-3', 'DELETE drafts/r-5']);
  const da = Object.keys(f.mails).filter((k) => f.mails[k]);
  assert.deepEqual(vorher.filter((k) => !da.includes(k)), ['alt1', 'alt3', 'alt5']);
});

test('geändert, verschwunden, gesendet, nicht lesbar seit dem Probelauf: Exit 4, KEINER gelöscht, nichts gesichert', async (t) => {
  const faelle = {
    'Text geändert, gleiche Nachrichten-ID': [{ alt2: entwurf(2, { raw: b64(mime('Neuer Text')) }) }, /seit dem Probelauf geändert/],
    'neue Nachrichten-ID': [{ alt2: undefined, neu2: entwurf(2) }, /nicht mehr.*bearbeitet, gesendet oder gelöscht/],
    verschwunden: [{ alt2: undefined }, /nicht mehr.*bearbeitet, gesendet oder gelöscht/],
    gesendet: [{ alt2: kunde({ labels: ['SENT'], thread: 't-2' }) }, /kein Entwurf/],
    'im Papierkorb': [{ alt2: entwurf(2, { labels: ['DRAFT', 'TRASH'] }) }, /kein Entwurf/],
    'nicht in der Entwurfsliste': [{ alt2: entwurf(2, { draftId: undefined }) }, /kein Entwurf mit dieser Nachrichten-ID/],
    'andere Entwurfs-ID': [{ alt2: entwurf(2, { draftId: 'r-9' }) }, /gehört zu einem anderen Entwurf/],
    'Sicherheitsmail im Verlauf': [{ code2: kunde({ labels: ['INBOX', 'Label_S'], thread: 't-2' }) }, /Sicherheitsmail/],
  };
  for (const [name, [x, muster]] of Object.entries(faelle)) {
    const { env, dir } = setup(t);
    const f = google({ mails: Object.fromEntries(Object.entries(drei(x)).filter(([, v]) => v)) });
    const r = await call(runMail, loeschen(1, 2, 3), { fetchImpl: f, env });
    assert.equal(r.code, 4, `${name}: ${r.err}`);
    assert.equal(draftCalls(f).length, 0, name);
    assert.deepEqual(status(r), ['nicht gelöscht', 'nicht gelöscht', 'nicht gelöscht'], name);
    assert.match(r.json.entwuerfe[1].grund, muster, name);
    assert.match(r.json.hinweis, /Kein Entwurf gelöscht/, name);
    assert.match(r.err, /kein Entwurf gelöscht.*r-2/i, name);
    assert.deepEqual(sicherungen(dir), [], name);
    ohneMailinhalt(r, name);
  }
  // nicht lesbar (5xx beim Lesen)
  const { env } = setup(t);
  const f = mitEingriff(google({ mails: drei() }), (m, p) => (p === 'messages/alt2' ? antwort(500) : undefined));
  const r = await call(runMail, loeschen(1, 2, 3), { fetchImpl: f, env });
  assert.equal(r.code, 4, r.err);
  assert.equal(draftCalls(f).length, 0);
});

test('Probelauf mit einem ungültigen Entwurf: Exit 4, Grund je Entwurf, kein Löschbefehl', async (t) => {
  for (const x of [{}, { weg9: kunde() }, { weg9: kunde({ labels: ['SENT'] }) }]) {
    const { env } = setup(t);
    const r = await call(runMail, [...PROBE, '--message', 'weg9'], { fetchImpl: google({ mails: drei(x) }), env });
    assert.equal(r.code, 4, r.err);
    assert.equal(r.json.loeschbefehl, undefined);
    assert.equal(r.json.entwuerfe[0].grund, undefined);
    assert.ok(r.json.entwuerfe[1].grund);
    ohneMailinhalt(r, JSON.stringify(x));
  }
});

test('Änderung zwischen erster und zweiter Prüfung: der geänderte bleibt, Abbruch, Rest nicht versucht (Exit 1 nach Teil, Exit 4 beim ersten)', async (t) => {
  const aendern = {
    'gleiche Nachrichten-ID, neuer Text': (mails, n) => { mails[`alt${n}`].raw = b64(mime('von Hand geändert')); },
    'neue Nachrichten-ID': (mails, n) => { mails[`neu${n}`] = { ...mails[`alt${n}`] }; delete mails[`alt${n}`]; },
    gesendet: (mails, n) => { mails[`alt${n}`] = { ...mails[`alt${n}`], labels: ['SENT'], draftId: undefined }; },
  };
  for (const [name, tu] of Object.entries(aendern)) {
    // Nr. 2 ändert sich, während Nr. 1 gelöscht wird
    {
      const { env, dir } = setup(t);
      const base = google({ mails: drei() });
      const f = mitEingriff(base, (m) => { if (m === 'DELETE') tu(base.mails, 2); return undefined; });
      const r = await call(runMail, loeschen(1, 2, 3), { fetchImpl: f, env });
      assert.equal(r.code, 1, `${name}: ${r.err}`);
      assert.deepEqual(geloescht(f), ['DELETE drafts/r-1'], name);
      assert.deepEqual(status(r), ['gelöscht', 'nicht gelöscht', 'nicht gelöscht'], name);
      assert.match(r.json.entwuerfe[2].grund, /nicht versucht/, name);
      assert.equal(sicherungen(dir).length, 2, `${name}: die des gelöschten und die des geänderten bleiben, die des unveränderten nicht`);
      assert.equal(fs.readFileSync(r.json.entwuerfe[1].sicherung, 'utf8'), mime('Alter Text 2'), `${name}: geprüfte Fassung`);
      assert.equal(r.json.entwuerfe[2].sicherung, undefined, name);
      ohneMailinhalt(r, name);
    }
    // Nr. 1 ändert sich nach der ersten Prüfung aller, vor dem ersten DELETE
    {
      const { env, dir } = setup(t);
      const base = google({ mails: drei() });
      let geaendert = false;
      const f = mitEingriff(base, (m, p) => {
        if (p === 'drafts/r-1' && !geaendert) { assert.equal(sicherungen(dir).length, 2, 'erste Prüfung vorbei'); geaendert = true; tu(base.mails, 1); }
        return undefined;
      });
      const r = await call(runMail, loeschen(1, 2), { fetchImpl: f, env });
      assert.equal(r.code, 4, `${name}: ${r.err}`);
      assert.equal(draftCalls(f).length, 0, name);
      assert.equal(sicherungen(dir).length, 1, `${name}: nur die des geänderten bleibt`);
      assert.equal(fs.readFileSync(r.json.entwuerfe[0].sicherung, 'utf8'), mime('Alter Text 1'), name);
      assert.match(r.json.hinweis, /mit sicherung/, name);
    }
  }
});

test('Teilabbruch durch Absage (4xx) beim zweiten: Ausgabe je Entwurf, Rest nicht versucht, Exit 1', async (t) => {
  const { env, dir } = setup(t);
  const f = mitEingriff(google({ mails: drei() }), (m, p) => (m === 'DELETE' && p === 'drafts/r-2' ? antwort(403, { error: { code: 403, message: 'Delegation denied' } }) : undefined));
  const r = await call(runMail, loeschen(1, 2, 3), { fetchImpl: f, env });
  assert.equal(r.code, 1);
  assert.deepEqual(status(r), ['gelöscht', 'nicht gelöscht', 'nicht gelöscht']);
  assert.deepEqual([r.json.geloescht, r.json.nichtGeloescht, r.json.unklar], [1, 2, 0]);
  assert.match(r.json.entwuerfe[1].grund, /API 403/);
  assert.match(r.err, /1 gelöscht \(r-1\), 2 nicht gelöscht \(r-2, r-3\), 0 unklar/);
  assert.match(r.json.hinweis, /ACHTUNG/);
  assert.equal(r.json.gegenprobe.ok, true, 'Gegenprobe gilt dem gelöschten');
  assert.equal(sicherungen(dir).length, 1);
  assert.doesNotMatch(r.err, /access-mail: Mail-Entwürfe/, 'keine Aufrufhilfe');
});

test('unklar (5xx, Abbruch): kein zweites DELETE, nachgelesen; weg → gelöscht und weiter, noch da oder nicht lesbar → unklar und Abbruch', async (t) => {
  for (const [wie, del] of Object.entries({ 'API 500': () => antwort(500), Abbruch: abbruch })) {
    for (const [lage, soll] of Object.entries({ weg: ['gelöscht', 'gelöscht', 'gelöscht'], da: ['gelöscht', 'unklar', 'nicht gelöscht'], unlesbar: ['gelöscht', 'unklar', 'nicht gelöscht'] })) {
      const name = `${wie}, ${lage}`;
      const { env, dir } = setup(t);
      const base = google({ mails: drei() });
      const versuche = [];
      const f = mitEingriff(base, (m, p) => {
        if (m === 'DELETE') {
          versuche.push(p);
          if (p !== 'drafts/r-2') return undefined;
          if (lage === 'weg') delete base.mails.alt2;
          return del();
        }
        return lage === 'unlesbar' && p === 'drafts/r-2' && versuche.includes('drafts/r-2') ? antwort(500) : undefined;
      });
      const r = await call(runMail, loeschen(1, 2, 3), { fetchImpl: f, env });
      assert.deepEqual(status(r), soll, `${name}: ${r.err}`);
      assert.equal(r.code, lage === 'weg' ? 0 : 1, name);
      assert.equal(versuche.filter((p) => p === 'drafts/r-2').length, 1, `${name}: ein Versuch`);
      assert.equal(versuche.includes('drafts/r-3'), lage === 'weg', name);
      assert.match(r.json.entwuerfe[1].grund, lage === 'weg' ? /nachgelesen: Entwurf ist weg/ : /im Postfach prüfen, NICHT wiederholen/, name);
      assert.equal(sicherungen(dir).length, lage === 'weg' ? 3 : 2, `${name}: Sicherung des unklaren bleibt`);
      assert.ok(fs.existsSync(r.json.entwuerfe[1].sicherung), name);
    }
  }
});

test('fehlender oder kaputter Stand, --message mit --delete, Kurzname, andere Schreibweise: Exit 2, kein Netzzugriff', async (t) => {
  const { env } = setup(t);
  const f = google({ mails: drei() });
  const d = stand(1);
  for (const [argv, muster] of [
    [[...PROBE, '--delete'], /--message geht nur im Probelauf/],
    [['draft-delete', '--from', FROM, '--draft', 'r-1', '--delete'], /Stand aus dem Probelauf fehlt/],
    [['draft-delete', '--from', FROM, '--draft', 'r-1@alt1', '--delete'], /Stand aus dem Probelauf fehlt/],
    [['draft-delete', '--from', FROM, '--draft', 'r-1@', '--delete'], /Stand/],
    [['draft-delete', '--from', FROM, '--draft', `${d}0`, '--delete'], /Stand/],
    [['draft-delete', '--from', FROM, '--draft', d, '--draft', 'r-2', '--delete'], /Stand/],
    [['draft-delete', '--from', FROM, '--draft', `${d},${stand(2)}`, '--delete'], /Stand/],
    [['draft-delete', '--from', FROM, '--delete'], /mindestens ein/],
    [['draft-delete', '--from', 'hello', '--draft', d, '--delete'], /genau so.*Probelauf/],
    [['draft-delete', '--from', FROM.toUpperCase(), '--draft', d, '--delete'], /genau so.*Probelauf/],
    [['draft-delete', '--from', FROM, `--draft=${d}`, '--delete'], /genau so.*Probelauf/],
    [['draft-delete', '--delete', '--from', FROM, '--draft', d], /genau so.*Probelauf/],
    [['draft-delete', '--draft', d, '--delete'], /--from/],
    [['draft-delete', '--from', FROM, '--draft', d, '--delete=ja'], /keinen Wert/],
    [['draft-delete', '--from', FROM, '--draft', d, '--delete', '--to', 'a@b.example'], /unbekannt/],
    [['draft-delete', '--from', FROM, '--all', '--delete'], /unbekannt/],
    [['draft-delete', '--from', FROM, '--draft', d, stand(2), '--delete'], /unerwartetes Argument/],
    [['draft-delete', '--from', 'hello', '--message', 'alt1,alt2'], /Nachrichten-ID/],
    [['draft-delete', '--from', 'hello', '--message', 'in:drafts'], /Nachrichten-ID/],
    [['draft-delete', '--from', 'hello', '--message', ''], /Nachrichten-ID/],
    [['draft-delete', '--from', 'hello'], /mindestens ein/],
  ]) {
    const r = await call(runMail, argv, { fetchImpl: f, env });
    assert.equal(r.code, 2, `${argv.join(' ')}: ${r.err.split('\n')[0]}`);
    assert.match(r.err.split('\n')[0], muster, argv.join(' '));
  }
  assert.equal(f.log.length, 0);
});

test('Obergrenze 5 und doppelte Angaben: Exit 2, kein Netzzugriff; genau 5 gehen', async (t) => {
  const { env } = setup(t);
  const n = Array.from({ length: 21 }, (_, i) => i + 1);
  const f = google({ mails: Object.fromEntries(n.map((i) => [`alt${i}`, entwurf(i)])) });
  for (const [argv, muster] of [
    [loeschen(...n), /höchstens 5/],
    [['draft-delete', '--from', 'hello', ...n.flatMap((i) => ['--message', `alt${i}`])], /höchstens 5/],
    [loeschen(1, 2, 1), /doppelt/],
    [loeschen(1, `r-1@alt2.${hash('x')}`), /doppelt/],
    [loeschen(1, `r-2@alt1.${hash('x')}`), /doppelt/],
    [[...PROBE, '--message', 'alt1'], /doppelt/],
  ]) {
    const r = await call(runMail, argv, { fetchImpl: f, env });
    assert.equal(r.code, 2, r.err.split('\n')[0]);
    assert.match(r.err.split('\n')[0], muster);
  }
  assert.equal(f.log.length, 0);
  const r = await call(runMail, loeschen(...n.slice(0, 5)), { fetchImpl: f, env });
  assert.equal(r.code, 0, r.err);
  assert.equal(draftCalls(f).length, 5);
});

test('falsches Postfach: Entwurf liegt woanders oder Token gehört einem anderen → Exit 4, nichts gelöscht; außerhalb der Mail-Delegierung → Exit 1 ohne Netz', async (t) => {
  {
    const { env } = setup(t);
    // Im Postfach mail@ gibt es die Entwürfe aus hello@ nicht
    const f = mitEingriff(google({ mails: drei() }), (m, p, u) => (u.pathname.includes(encodeURIComponent(`mail@${DOM}`)) && /^(messages|threads)\//.test(p) ? antwort(404, NICHT_DA) : undefined));
    const argv = loeschen(1, 2);
    argv[2] = `mail@${DOM}`;
    const r = await call(runMail, argv, { fetchImpl: f, env });
    assert.equal(r.code, 4, r.err);
    assert.equal(draftCalls(f).length, 0);
  }
  {
    const { env } = setup(t);
    const f = mitEingriff(google({ mails: drei() }), (m, p) => (p === 'profile' ? antwort(200, { emailAddress: `mail@${DOM}` }) : undefined));
    const r = await call(runMail, loeschen(1, 2), { fetchImpl: f, env });
    assert.equal(r.code, 4, r.err);
    assert.match(r.json.entwuerfe[0].grund, /Token gehört zu/);
    assert.equal(draftCalls(f).length, 0);
  }
  const { env } = setup(t, { ...KONFIG, accounts: { ...KONFIG.accounts, ext: { email: 'x@fremd.example', delegated: 'sa-alt.json' } } });
  const f = google();
  for (const from of ['ext', 'x@fremd.example', 'jemand@fremd.example']) {
    const r = await call(runMail, ['draft-delete', '--from', from, '--draft', stand(1), '--delete'], { fetchImpl: f, env });
    assert.equal(r.code, 1, from);
  }
  assert.equal(f.log.length, 0);
});

test('Entwurfs-ID nicht eindeutig, fremder Verlauf oder Versand-Pfad: kein DELETE, Exit 4', async (t) => {
  const faelle = [
    [{ id: 'r-1', message: { id: 'alt1', threadId: 't-1' } }, { id: 'r-2', message: { id: 'alt1', threadId: 't-1' } }],
    [{ id: 'r-1', message: { id: 'alt1', threadId: 't-2' } }],
    [{ id: '../messages/m1', message: { id: 'alt1', threadId: 't-1' } }],
    [{ id: 'send', message: { id: 'alt1', threadId: 't-1' } }],
  ];
  for (const drafts of faelle) {
    for (const d of [stand(1), stand(1).replace('r-1', 'send')]) {
      const wo = `${d} ${JSON.stringify(drafts)}`;
      const { env } = setup(t);
      let versucht = false;
      const f = mitEingriff(google({ mails: drei() }), (m, p) => {
        if (m === 'DELETE') versucht = true;
        return m === 'GET' && p === 'drafts' ? antwort(200, { drafts }) : undefined;
      });
      const r = await call(runMail, loeschen(d), { fetchImpl: f, env });
      assert.equal(r.code, 4, `${wo}: ${r.err}`);
      assert.equal(versucht, false, wo);
    }
  }
});

test('draft-delete: eine Sicherung scheitert → kein DELETE, keine Sicherung bleibt', async (t) => {
  for (const [name, stoere] of Object.entries({
    'Git-Repo': ({ dir }) => { fs.mkdirSync(path.join(dir, '.git')); return [{}, stand(2)]; },
    'raw leer': () => [{ raw: '' }, `r-2@alt2.${hash('')}`],
  })) {
    const s = setup(t);
    const [x, d] = stoere(s);
    const f = google({ mails: drei({ alt2: entwurf(2, x) }) });
    const r = await call(runMail, loeschen(1, d), { fetchImpl: f, env: s.env });
    assert.equal(r.code, 4, `${name}: ${r.err}`);
    assert.match(JSON.stringify(r.json.entwuerfe), /Sicherung/, name);
    assert.equal(draftCalls(f).length, 0, name);
    assert.deepEqual(sicherungen(s.dir), [], name);
  }
});

test('draft-delete, Gegenprobe: andere Nachricht fehlt danach oder Verlauf nicht lesbar → ok:false, Exit 1, nicht wiederholen', async (t) => {
  const kopf = (id) => ({ id, threadId: 't-1', labelIds: ['INBOX'], payload: { headers: [] } });
  const faelle = {
    'Nachricht fehlt': () => antwort(200, { id: 't-1', messages: [kopf('kunde1')] }),
    'Entwurf noch da': () => antwort(200, { id: 't-1', messages: ['kunde1', 'kunde2', 'alt1'].map(kopf) }),
    'Verlauf 404, obwohl er weitere Mails hatte': () => antwort(404, NICHT_DA),
    'nicht lesbar': () => antwort(500, {}),
  };
  for (const [name, danach] of Object.entries(faelle)) {
    const { env } = setup(t);
    let weg = false;
    const f = mitEingriff(google({ mails: drei({ kunde2: kunde() }) }), (m, p) => {
      if (m === 'DELETE') { weg = true; return undefined; }
      return weg && p === 'threads/t-1' ? danach() : undefined;
    });
    const r = await call(runMail, loeschen(1), { fetchImpl: f, env });
    assert.equal(r.code, 1, `${name}: ${r.err}`);
    assert.match(r.err, /1 gelöscht \(r-1\).*Gegenprobe nicht bestanden, NICHT wiederholen/, name);
    assert.equal(r.json.gegenprobe.ok, false, name);
    assert.match(r.json.hinweis, /ACHTUNG/, name);
    assert.equal(draftCalls(f).length, 1, name);
  }
});

test('deleteCheckedDraft: fremdes Postfach, ungültige IDs, fehlende oder andere Entwurfs-ID → kein DELETE, nichtsGeschrieben', async () => {
  const methoden = [];
  const f = async (url, init = {}) => {
    methoden.push(init.method ?? 'GET');
    const p = new URL(url).pathname;
    if (p.endsWith('/profile')) return antwort(200, { emailAddress: 'owner@example.org' });
    if (p.endsWith('/drafts/r-1')) return antwort(200, { id: 'r-1', message: { id: 'm-1', threadId: 't-1', labelIds: ['DRAFT'], raw: b64('neu') } });
    return antwort(200, { drafts: [{ id: 'r-1', message: { id: 'm-1', threadId: 't-1' } }] });
  };
  for (const [o, muster] of [
    [{ expectedMailbox: 'mail@example.org' }, /gehört zu owner@example\.org.*nichts gelöscht$/],
    [{ expectedMailbox: 'me' }, /expectedMailbox.*nichts gelöscht$/],
    [{ messageId: 'm/1' }, /ungültig; nichts gelöscht$/],
    [{ threadId: undefined }, /ungültig; nichts gelöscht$/],
    [{ messageId: ['m-1', 'm-2'] }, /ungültig; nichts gelöscht$/],
    [{ draftId: undefined }, /Entwurfs-ID.*nichts gelöscht$/],
    [{ draftId: 'r-2' }, /anderen Entwurf.*nichts gelöscht$/],
    [{ previousRaw: undefined }, /previousRaw.*nichts gelöscht$/],
    [{}, /seit dem Lesen geändert.*nichts gelöscht$/],
  ]) {
    await assert.rejects(gmail.deleteCheckedDraft({ token: 'T', expectedMailbox: 'owner@example.org', draftId: 'r-1', messageId: 'm-1', threadId: 't-1', previousRaw: b64('alt'), ...o, fetchImpl: f, deleteImpl: f }),
      (e) => muster.test(e.message) && e.nichtsGeschrieben === true, String(muster));
  }
  assert.ok(methoden.every((m) => m === 'GET'));
});

test('draft-delete nimmt dieselbe Sperre wie draft --replace: Verlauf belegt → Exit 4, keiner gelöscht; danach sind alle Sperren frei', async (t) => {
  const { lockThread } = await import('../src/mail/thread-lock.js');
  const { env, dir } = setup(t);
  const f = google({ mails: drei() });
  const frei = await lockThread({ mailbox: FROM, threadId: 't-2' });
  const r = await call(runMail, loeschen(1, 2, 3), { fetchImpl: f, env });
  await frei();
  assert.equal(r.code, 4, r.err);
  assert.match(r.json.entwuerfe[1].grund, /anderer Aufruf/);
  assert.equal(draftCalls(f).length, 0);
  assert.deepEqual(sicherungen(dir), []);
  assert.equal((await call(runMail, loeschen(1, 2, 3), { fetchImpl: f, env })).code, 0, 'Sperren wieder frei');
});

test('unvollständiger Entwurf fällt schon im Probelauf auf: kein Löschbefehl, also keine Rückfrage für nichts', async (t) => {
  const { env } = setup(t);
  const r = await call(runMail, PROBE, { fetchImpl: google({ mails: drei({ alt1: entwurf(1, { raw: b64('kein MIME') }) }) }), env });
  assert.equal(r.code, 4, r.err);
  assert.match(r.json.entwuerfe[0].grund, /Sicherung nicht möglich/);
  assert.equal(r.json.loeschbefehl, undefined);
});

test('Löschbefehl passt in die Rückfrage: 5 Entwürfe mit den längsten echten IDs und unserer längsten Adresse unter 512 Zeichen', () => {
  // Längen wie am echten Gmail: Entwurfs-ID „r“ mit bis zu 20 Zeichen Zahl (auch negativ), Nachrichten-ID 16 Hex, Abdruck 12 Hex
  const lang = `r-${'9'.repeat(19)}@${'f'.repeat(16)}.${'a'.repeat(12)}`;
  const befehl = ['access-mail', 'draft-delete', '--from', 'warehouse@armagnac.de', ...Array.from({ length: DELETE_MAX }, () => ['--draft', lang]).flat(), '--delete'].join(' ');
  assert.ok(befehl.length <= 512, `${befehl.length}`);
});

test('Löschbefehl über 512 Zeichen: weder ausgegeben noch angenommen (Exit 2, nichts gelöscht); genau 512 gehen', async (t) => {
  for (const laenge of [512, 513]) {
    const { env, dir } = setup(t);
    const ids = ['r-1', 'r-2', 'r-3'];
    const befehl = () => `access-mail draft-delete --from ${FROM} ${ids.map((id, i) => `--draft ${id}@alt${i + 1}.${hash(mime(`Alter Text ${i + 1}`))}`).join(' ')} --delete`;
    for (let i = 0; befehl().length < laenge; i = (i + 1) % 3) ids[i] += '9';
    assert.equal(befehl().length, laenge);
    const f = google({ mails: drei(Object.fromEntries(ids.map((draftId, i) => [`alt${i + 1}`, entwurf(i + 1, { draftId })]))) });
    const probelauf = await call(runMail, [...PROBE, '--message', 'alt2', '--message', 'alt3'], { fetchImpl: f, env });
    f.log.length = 0;
    const echt = await call(runMail, befehl().split(' ').slice(1), { fetchImpl: f, env });
    if (laenge === 512) {
      assert.equal(probelauf.code, 0, probelauf.err);
      assert.equal(probelauf.json.loeschbefehl, befehl());
      assert.equal(echt.code, 0, echt.err);
      assert.equal(draftCalls(f).length, 3);
      continue;
    }
    for (const r of [probelauf, echt]) {
      assert.equal(r.code, 2, r.err.split('\n')[0]);
      assert.match(r.err.split('\n')[0], /513 Zeichen.*erlaubt sind 512; nichts gelöscht\. Weniger Entwürfe je Aufruf/);
      assert.doesNotMatch(r.out, /--delete/);
    }
    assert.equal(f.log.length, 0, 'mit --delete kein Netzzugriff');
    assert.deepEqual(sicherungen(dir), []);
  }
});

/** Echter lokaler Server für das Löschen; zählt jede Anfrage. Alles andere beantwortet die Attrappe. */
async function loeschServer(t, antworten) {
  const anfragen = [];
  const srv = http.createServer((req, res) => {
    anfragen.push(`${req.method} ${decodeURIComponent(req.url).split('/').slice(5).join('/')}`);
    antworten(req, res);
  });
  await new Promise((f) => { srv.listen(0, '127.0.0.1', f); });
  t.after(() => { srv.closeAllConnections(); srv.close(); });
  const lokal = (url) => `http://127.0.0.1:${srv.address().port}${new URL(url).pathname}`;
  // Gmail ist https; umgelenkt wird nur das Ziel, Verhalten und Optionen bleiben die der echten Anfrage
  t.mock.method(https, 'request', (url, opt, cb) => http.request(lokal(url), opt, cb));
  const base = google({ mails: drei() });
  const f = async (url, init = {}) => (init.method === 'DELETE' ? fetch(lokal(url), init) : base(url, init));
  return { anfragen, f, base };
}

test('echter Server: ein DELETE löst genau eine Anfrage aus, auch bei Weiterleitung (307, 308) und 421; Ausgang unklar, Abbruch, Exit 1', async (t) => {
  for (const code of [307, 308, 421]) {
    await t.test(String(code), async (t2) => {
      const { env, dir } = setup(t2);
      const { anfragen, f } = await loeschServer(t2, (req, res) => {
        if (anfragen.length > 1) { res.writeHead(204).end(); return; }
        res.writeHead(code, code === 421 ? {} : { Location: req.url.replace(/r-1$/, 'r-2') }).end();
      });
      const r = await call(runMail, loeschen(1, 3), { fetchImpl: f, deleteImpl: undefined, env });
      assert.deepEqual(anfragen, ['DELETE drafts/r-1']);
      assert.equal(r.code, 1, r.err);
      assert.deepEqual(status(r), ['unklar', 'nicht gelöscht']);
      assert.match(r.json.entwuerfe[0].grund, new RegExp(`API ${code}.*NICHT wiederholen`));
      assert.equal(sicherungen(dir).length, 1);
    });
  }
});

test('S573: 421 mit Fehler-JSON in Gmails Form ist unklar, Exit 1 statt 4; ist der Entwurf danach weg, gilt er als gelöscht', async (t) => {
  for (const [name, weg, exit, soll] of [['noch da', false, 1, 'unklar'], ['weg', true, 0, 'gelöscht']]) {
    await t.test(name, async (t2) => {
      const { env, dir } = setup(t2);
      const { anfragen, f, base } = await loeschServer(t2, (req, res) => {
        if (weg) delete base.mails.alt1;
        res.writeHead(421, { 'Content-Type': 'application/json' }).end(JSON.stringify({ error: { code: 421, message: 'Misdirected Request' } }));
      });
      const r = await call(runMail, loeschen(1), { fetchImpl: f, deleteImpl: undefined, env });
      assert.deepEqual(anfragen, ['DELETE drafts/r-1']);
      assert.equal(r.code, exit, r.err);
      assert.deepEqual(status(r), [soll]);
      if (!weg) assert.match(r.json.entwuerfe[0].grund, /API 421; Entwurf evtl\. gelöscht.*NICHT wiederholen/);
      assert.ok(!/nichts gelöscht|kein Entwurf gelöscht/.test(r.err + r.out));
      assert.equal(sicherungen(dir).length, 1);
    });
  }
});

test('echter Server: 204 gelöscht, Absage in Gmails Form sicher nicht gelöscht, Absage als HTML und Abbruch unklar; je eine Anfrage', async (t) => {
  const faelle = {
    204: [(res) => res.writeHead(204).end(), 0, 'gelöscht'],
    '403 von Gmail': [(res) => res.writeHead(403, { 'Content-Type': 'application/json' }).end(JSON.stringify({ error: { code: 403, message: 'Delegation denied' } })), 4, 'nicht gelöscht'],
    '403 als HTML': [(res) => res.writeHead(403).end('<html>Proxy</html>'), 1, 'unklar'],
    'Verbindung weg': [(res) => res.destroy(), 1, 'unklar'],
    'Antwort bricht ab': [(res) => { res.writeHead(200, { 'Content-Length': 100 }); res.write('{'); setImmediate(() => res.destroy()); }, 1, 'unklar'],
  };
  for (const [name, [tu, exit, soll]] of Object.entries(faelle)) {
    await t.test(name, async (t2) => {
      const { env } = setup(t2);
      const { anfragen, f, base } = await loeschServer(t2, (req, res) => { if (exit === 0) delete base.mails.alt1; tu(res); });
      const r = await call(runMail, loeschen(1), { fetchImpl: f, deleteImpl: undefined, env });
      assert.deepEqual(anfragen, ['DELETE drafts/r-1']);
      assert.equal(r.code, exit, r.err);
      assert.deepEqual(status(r), [soll]);
    });
  }
});

test('Sicherung bleibt, wenn der nicht gelöschte Entwurf danach nicht lesbar ist', async (t) => {
  for (const [name, danach] of Object.entries({ 500: () => antwort(500), HTML: () => html(200), Abbruch: abbruch })) {
    const { env, dir } = setup(t);
    let abgelehnt = false;
    const f = mitEingriff(google({ mails: drei() }), (m, p) => {
      if (m === 'DELETE') { abgelehnt = true; return antwort(403, { error: { code: 403, message: 'Delegation denied' } }); }
      return abgelehnt && p === 'drafts/r-1' ? danach() : undefined;
    });
    const r = await call(runMail, loeschen(1, 2), { fetchImpl: f, env });
    assert.equal(r.code, 4, `${name}: ${r.err}`);
    assert.equal(sicherungen(dir).length, 1, `${name}: nur die des unlesbaren`);
    assert.equal(fs.readFileSync(r.json.entwuerfe[0].sicherung, 'utf8'), mime('Alter Text 1'), name);
    assert.equal(r.json.entwuerfe[1].sicherung, undefined, name);
  }
});

test('fehlt vor einem DELETE ein später ausstehender Entwurf in der neu gelesenen Liste, wird nichts (weiter) gelöscht', async (t) => {
  const fort = {
    verschwunden: (mails, n) => { delete mails[`alt${n}`]; },
    gesendet: (mails, n) => { mails[`alt${n}`] = { ...mails[`alt${n}`], labels: ['SENT'], draftId: undefined }; },
    'neue Nachrichten-ID': (mails, n) => { mails[`neu${n}`] = { ...mails[`alt${n}`] }; delete mails[`alt${n}`]; },
  };
  for (const [name, tu] of Object.entries(fort)) {
    // vor dem ersten DELETE, nach der Sicherung
    {
      const { env, dir } = setup(t);
      const base = google({ mails: drei() });
      let weg = false;
      const f = mitEingriff(base, () => { if (!weg && sicherungen(dir).length === 2) { weg = true; tu(base.mails, 2); } return undefined; });
      const r = await call(runMail, loeschen(1, 2), { fetchImpl: f, env });
      assert.deepEqual(geloescht(f), [], name);
      assert.equal(r.code, 4, `${name}: ${r.err}`);
      assert.match(r.json.entwuerfe[0].grund, /nicht versucht/, name);
      assert.match(r.json.entwuerfe[1].grund, /nicht mehr so in der Entwurfsliste/, name);
      assert.match(r.err, /r-2: Entwurf steht nicht mehr/, name);
      assert.deepEqual([sicherungen(dir).length, r.json.entwuerfe[0].sicherung], [1, undefined], name);
      assert.equal(fs.readFileSync(r.json.entwuerfe[1].sicherung, 'utf8'), mime('Alter Text 2'), name);
      ohneMailinhalt(r, name);
    }
    // vor dem zweiten DELETE: Nr. 3 fehlt, also bleibt auch Nr. 2
    {
      const { env, dir } = setup(t);
      const base = google({ mails: drei() });
      const f = mitEingriff(base, (m) => { if (m === 'DELETE') tu(base.mails, 3); return undefined; });
      const r = await call(runMail, loeschen(1, 2, 3), { fetchImpl: f, env });
      assert.deepEqual(geloescht(f), ['DELETE drafts/r-1'], name);
      assert.equal(r.code, 1, `${name}: ${r.err}`);
      assert.deepEqual(status(r), ['gelöscht', 'nicht gelöscht', 'nicht gelöscht'], name);
      assert.equal(sicherungen(dir).length, 2, `${name}: gelöschter und fehlender`);
    }
  }
});

test('„weg“ nur bei Gmails eigener 404-Antwort: HTML, leeres JSON oder fremder Fehler nach unklarem Löschen → unklar, Abbruch, Exit 1', async (t) => {
  const faelle = {
    HTML: [() => html(404), false],
    'leeres JSON': [() => antwort(404), false],
    'JSON ohne notFound': [() => antwort(404, { error: { code: 404, message: 'Unknown path' } }), false],
    'JSON mit anderem Code': [() => antwort(404, { error: { ...NICHT_DA.error, code: 502 } }), false],
    'Gmail 404': [() => antwort(404, NICHT_DA), true],
  };
  for (const [name, [danach, weg]] of Object.entries(faelle)) {
    const { env, dir } = setup(t);
    let versucht = false;
    const f = mitEingriff(google({ mails: { alt1: entwurf(1), alt2: entwurf(2) } }), (m, p) => {
      if (m === 'DELETE' && p === 'drafts/r-1') { versucht = true; return antwort(500); }
      return versucht && (p === 'drafts/r-1' || p === 'threads/t-1') ? danach() : undefined;
    });
    const r = await call(runMail, loeschen(1, 2), { fetchImpl: f, env });
    assert.deepEqual(status(r), weg ? ['gelöscht', 'gelöscht'] : ['unklar', 'nicht gelöscht'], `${name}: ${r.err}`);
    assert.equal(r.code, weg ? 0 : 1, name);
    assert.equal(sicherungen(dir).length, weg ? 2 : 1, name);
  }
});

test('Gegenprobe: Verlauf antwortet mit 404 als HTML → nicht belegt, Exit 1', async (t) => {
  const { env } = setup(t);
  let weg = false;
  const f = mitEingriff(google({ mails: { alt1: entwurf(1) } }), (m, p) => {
    if (m === 'DELETE') weg = true;
    return weg && p === 'threads/t-1' ? html(404) : undefined;
  });
  const r = await call(runMail, loeschen(1), { fetchImpl: f, env });
  assert.equal(r.code, 1, r.err);
  assert.equal(r.json.gegenprobe.ok, false);
});

test('Probelauf: Empfänger und Betreff kommen aus demselben Rohinhalt wie der Fingerabdruck, in einer Lesung', async (t) => {
  const { env } = setup(t);
  const betreff = '=?UTF-8?B?UsO8Y2tmcmFnZQ==?=';
  // Die Kopfzeilen-Ansicht zeigt noch die alte Fassung, der Rohinhalt schon die neue
  const base = google({ mails: { alt1: entwurf(1, { headers: { To: 'Alt <alt@kunde.example>', Subject: 'Alter Betreff' }, raw: b64(mime('Neu', betreff)) }) } });
  const r = await call(runMail, PROBE, { fetchImpl: base, env });
  assert.equal(r.code, 0, r.err);
  const [e] = r.json.entwuerfe;
  assert.deepEqual([e.an, e.betreff, e.datum, e.stand], ['Kunde <k@kunde.example>', 'Rückfrage', 'Mon, 21 Dec 2026 10:00:00 +0100', `r-1@alt1.${hash(mime('Neu', betreff))}`]);
  assert.equal(base.log.filter((c) => c.path.endsWith('/messages/alt1') && c.q.format === 'raw').length, 1);
});
