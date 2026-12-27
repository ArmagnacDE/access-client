// S582: Gmail nennt für manche Entwürfe eine Entwurfs-ID der Form „s:<Ziffern>“ (am echten Postfach gemessen, 27.12.2026).
// Löschen, Ersetzen und Nachlesen müssen damit gehen, auch über den Entwurfsdienst; jede andere neue Form bleibt gesperrt.
// Ohne Netz, alle Daten erfunden.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import path from 'node:path';
import { call, DOM, draftCalls, google, SA_KEY, setup } from './helpers/google-mail-fake.mjs';
import { tmpDir } from './helpers/tmpdir.mjs';
import { run as runMail } from '../src/mail/cli.js';
import { parseTargets } from '../src/mail/delete.js';
import { checkServiceDraftsGet, configureGmailGuard, deleteCheckedDraft, draftExists, gmailGet, gmailPost, resolveDraftId, serviceDraftDelete, updateCheckedDraft } from '../src/gmail.js';
import { getDelegatedToken } from '../src/google-auth.js';
import { MAIL_SERVICE_TOKEN } from '../src/mail-service/client.js';
import { createMailService, validateServiceConfig } from '../src/mail-service/server.js';

configureGmailGuard({ blockedLabel: 'agent-no-read', requireLabel: true, blockSecurityContent: true });

const ID = 's:12345678901234567890';
const KODIERT = 's%3A12345678901234567890'; // so bildet Googles eigener Client die Adresse
const BOX = `hello@${DOM}`;
const RAW = Buffer.from('To: Kunde <k@kunde.example>\r\nSubject: Re: Frage\r\n\r\nAlter Text\r\n').toString('base64url');
const mails = (draftId = ID) => ({
  kunde1: { labels: ['INBOX'], headers: { From: 'Kunde <k@kunde.example>', Subject: 'Frage', 'Message-ID': '<o@kunde.example>' }, thread: 't-1' },
  alt1: { labels: ['DRAFT'], headers: { To: 'Kunde <k@kunde.example>', Subject: 'Re: Frage' }, thread: 't-1', draftId, raw: RAW },
});
const PROBE = ['draft-delete', '--from', 'hello', '--message', 'alt1'];
const ERSETZEN = ['draft', '--from', 'hello', '--reply-to', 'kunde1', '--body', 'Neuer Text', '--replace', 'alt1'];
/** Angefragte Pfade auf einen einzelnen Entwurf, so wie sie auf die Leitung gehen. */
const entwurfsPfade = (f) => f.log.filter((c) => c.path.includes('/drafts/')).map((c) => `${c.method} ${new URL(c.url).pathname.split('/').slice(5).join('/')}`);
/** Formen, die keine Entwurfs-ID sind; am Ende die, die nur fast „s:<Ziffern>“ sind. */
const UNGUELTIG = ['', 'a/b', 'r%2D1', 's%3A1', 's%253A1', '.', '..', 'a.b', '../send', 'r-1?x=1', 'r-1#x', 'r 1', 'r-1\n', 'a:1', 'send:1',
  's:', 's:1a', 's:-1', 's:1:2', 's:1/send', 's:1:send', 's:send', 'S:1', 'rs:1', 's::1', ' s:1', 's:1 ', 's:1\n', 's:1?x=1', 's:1.', 's:１', `s:${'1'.repeat(199)}`];

test('Probelauf, ausgegebener Löschbefehl und Löschen gehen mit s:<Ziffern>; Pfad an Gmail kodiert', async (t) => {
  const { env } = setup(t);
  const f = google({ mails: mails() });
  const probe = await call(runMail, PROBE, { fetchImpl: f, env });
  assert.equal(probe.code, 0, probe.err);
  assert.equal(probe.json.entwuerfe[0].entwurfId, ID);
  assert.match(probe.json.loeschbefehl, new RegExp(` --draft ${ID}@alt1\\.[0-9a-f]{12} --delete$`));
  assert.equal(draftCalls(f).length, 0);
  const r = await call(runMail, probe.json.loeschbefehl.split(' ').slice(1), { fetchImpl: f, env });
  assert.equal(r.code, 0, r.err);
  assert.equal(r.json.gegenprobe.ok, true);
  assert.equal(f.mails.alt1, undefined);
  assert.deepEqual([...new Set(entwurfsPfade(f))], [`GET drafts/${KODIERT}`, `DELETE drafts/${KODIERT}`]);
});

test('unklares Löschen: Nachlesen (draftExists) findet den Entwurf mit s:<Ziffern> als weg', async (t) => {
  const { env } = setup(t);
  const f = google({ mails: mails() });
  const befehl = (await call(runMail, PROBE, { fetchImpl: f, env })).json.loeschbefehl.split(' ').slice(1);
  const deleteImpl = async () => { delete f.mails.alt1; return { ok: false, status: 500, json: async () => ({}) }; };
  const r = await call(runMail, befehl, { fetchImpl: f, deleteImpl, env });
  assert.equal(r.code, 0, r.err);
  assert.match(r.json.entwuerfe[0].grund, /nachgelesen: Entwurf ist weg/);
});

test('draft --replace geht mit s:<Ziffern>: ein PUT, Pfad kodiert, id im Rumpf unkodiert', async (t) => {
  const { env } = setup(t);
  const f = google({ mails: mails() });
  const r = await call(runMail, ERSETZEN, { fetchImpl: f, env });
  assert.equal(r.code, 0, r.err);
  assert.equal(r.json.entwurfId, ID);
  assert.equal(r.json.gegenprobe.ok, true);
  assert.deepEqual(entwurfsPfade(f), [`GET drafts/${KODIERT}`, `PUT drafts/${KODIERT}`]);
  assert.equal(JSON.parse(draftCalls(f)[0].body).id, ID);
});

test('echter Server: GET, PUT und DELETE kommen mit drafts/s%3A<Ziffern> an; eine alte ID bleibt unverändert', async (t) => {
  const anfragen = [];
  const srv = http.createServer((req, res) => {
    anfragen.push(`${req.method} ${req.url}`);
    req.resume();
    res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify({ id: decodeURIComponent(req.url.split('?')[0].split('/').at(-1)) }));
  });
  await new Promise((ok) => { srv.listen(0, '127.0.0.1', ok); });
  t.after(() => { srv.closeAllConnections(); srv.close(); });
  const lokal = (url) => String(url).replace('https://gmail.googleapis.com', `http://127.0.0.1:${srv.address().port}`);
  t.mock.method(https, 'request', (url, opt, cb) => http.request(lokal(url), opt, cb));
  const fetchImpl = (url, init) => fetch(lokal(url), init);
  for (const [draftId, pfad] of [[ID, KODIERT], ['r-123_a', 'r-123_a']]) {
    anfragen.length = 0;
    assert.equal(await draftExists({ token: 'T', mailbox: 'a@example.org', draftId, fetchImpl }), true);
    await gmailPost({ token: 'T', mailbox: 'a@example.org', method: 'PUT', path: `drafts/${draftId}`, body: { id: draftId } });
    await serviceDraftDelete({ token: 'T', mailbox: 'a@example.org', draftId });
    const p = `/gmail/v1/users/a%40example.org/drafts/${pfad}`;
    assert.deepEqual(anfragen, [`GET ${p}?format=minimal&fields=id`, `PUT ${p}`, `DELETE ${p}`]);
  }
});

let nr = 0;
/** Entwurfsdienst auf einem Socket, wie in mail-service.test.mjs. */
async function dienst(t, stand = mails()) {
  const sock = path.join(tmpDir('draft-id-', t), 's.sock');
  const g = google({ mails: stand });
  const audit = [];
  const tokenRufe = [];
  const key = { ...SA_KEY, client_email: `draft-id-${++nr}@p.iam.gserviceaccount.com` };
  const svc = createMailService({
    config: validateServiceConfig({ domains: [DOM], blockedLabel: 'agent-no-read' }),
    getToken: (mailbox, scope) => tokenRufe.push(scope) && getDelegatedToken({ key, sub: mailbox, scopes: [scope], fetchImpl: g, viaMailService: false }),
    fetchImpl: g, deleteImpl: g, audit: (e) => audit.push(e),
  });
  const server = http.createServer((req, res) => svc.handle(req, res, { socket: 'test' }));
  await new Promise((ok) => { server.listen(sock, ok); });
  const alt = process.env.ACCESS_MAIL_SERVICE;
  process.env.ACCESS_MAIL_SERVICE = sock;
  t.after(() => {
    if (alt === undefined) delete process.env.ACCESS_MAIL_SERVICE; else process.env.ACCESS_MAIL_SERVICE = alt;
    server.closeAllConnections();
    server.close();
  });
  const roh = (method, rest, body) => new Promise((ok, fehler) => {
    const req = http.request({ socketPath: sock, agent: false, method, path: `/gmail/v1/users/${encodeURIComponent(BOX)}/${rest}` }, (res) => { res.resume(); res.on('end', () => ok(res.statusCode)); });
    req.on('error', fehler);
    req.end(body == null ? undefined : JSON.stringify(body));
  });
  return { g, audit, tokenRufe, roh };
}
const amDienstVorbei = async () => { throw new Error('am Dienst vorbei'); };

test('über den Entwurfsdienst: Probelauf, Ersetzen, Nachlesen und Löschen mit s:<Ziffern>, ID nicht im Protokoll', async (t) => {
  const { g, audit } = await dienst(t);
  const { env } = setup(t);
  const deps = { fetchImpl: amDienstVorbei, env };
  const probe = await call(runMail, PROBE, deps);
  assert.equal(probe.code, 0, probe.err);
  const ersetzt = await call(runMail, ERSETZEN, deps);
  assert.equal(ersetzt.code, 0, ersetzt.err);
  assert.equal(ersetzt.json.entwurfId, ID);
  assert.equal(await draftExists({ token: MAIL_SERVICE_TOKEN, mailbox: BOX, draftId: ID }), true);
  const neu = await call(runMail, ['draft-delete', '--from', 'hello', '--message', ersetzt.json.nachrichtId], deps);
  assert.equal(neu.code, 0, neu.err);
  const weg = await call(runMail, neu.json.loeschbefehl.split(' ').slice(1), deps);
  assert.equal(weg.code, 0, weg.err);
  assert.equal(await draftExists({ token: MAIL_SERVICE_TOKEN, mailbox: BOX, draftId: ID }), false);
  assert.deepEqual([...new Set(entwurfsPfade(g))].sort(), ['DELETE', 'GET', 'PUT'].map((m) => `${m} drafts/${KODIERT}`));
  assert.ok(audit.some((e) => e.method === 'DELETE' && e.route === 'drafts/<id>' && e.status === 204));
  assert.doesNotMatch(JSON.stringify(audit), /1234567890/);
});

test('Dienst: nur s:<Ziffern> kommt neu dazu, roh oder als %3A; alles andere und Senden abgelehnt, ohne Google zu fragen', async (t) => {
  const { g, tokenRufe, roh } = await dienst(t);
  const body = { id: ID, message: { raw: RAW } };
  for (const form of [ID, KODIERT, KODIERT.replace('%3A', '%3a')]) assert.equal(await roh('GET', `drafts/${form}?format=minimal`), 200, form);
  assert.equal(await roh('PUT', `drafts/${KODIERT}`, { ...body, id: KODIERT }), 400, 'id im Rumpf ist die unkodierte');
  g.log.length = 0;
  tokenRufe.length = 0;
  for (const id of ['s%253A1', 's%3A', 's%3A1a', 's%3A1%2Fsend', 's%3A1%3Asend', 's%3Asend', '%73%3A1', 'r%2D1', 'a%3A1', 's%2F1', 's%3A1.', 's%3A1%20', 's%3A1/send', 's:1:send', 'send', 'send:1', 'send%3A1']) {
    for (const method of ['GET', 'PUT', 'DELETE', 'POST']) {
      const s = await roh(method, `drafts/${id}${method === 'GET' ? '?format=minimal' : ''}`, method === 'GET' || method === 'DELETE' ? null : body);
      assert.ok([400, 403, 405].includes(s), `${method} ${id}: ${s}`);
    }
  }
  assert.equal(await roh('POST', `drafts/${KODIERT}`, body), 405);
  for (const p of ['messages/s%3A1?format=full', 'messages/s:1?format=full', 'threads/s%3A1', 'threads/s:1']) assert.equal(await roh('GET', p), 403, p);
  assert.equal(await roh('POST', 'drafts', { message: { raw: RAW, threadId: 's:1' } }), 400, 'Verlaufs-ID so streng wie vorher');
  assert.equal(g.log.length, 0);
  assert.deepEqual(tokenRufe, [], 'nicht einmal ein Token geholt');
});

test('jede andere Form bleibt an jeder Prüfstelle gesperrt, ohne Anfrage', async () => {
  let rief = 0;
  const f = async () => { rief++; return { ok: true, status: 200, json: async () => ({}) }; };
  const o = { token: 'T', mailbox: 'a@example.org', fetchImpl: f };
  for (const id of UNGUELTIG) {
    const wo = JSON.stringify(id);
    for (const method of ['PUT', 'POST']) await assert.rejects(gmailPost({ ...o, method, path: `drafts/${id}`, body: {} }), Error, `gmailPost ${wo}`);
    await assert.rejects(draftExists({ ...o, draftId: id }), /Entwurfs-ID ungültig/, `draftExists ${wo}`);
    await assert.rejects(serviceDraftDelete({ token: 'T', mailbox: 'a@example.org', draftId: id, deleteImpl: f }), /Entwurfs-ID ungültig/, `serviceDraftDelete ${wo}`);
    await assert.rejects(deleteCheckedDraft({ token: 'T', expectedMailbox: 'a@example.org', draftId: id, messageId: 'm1', threadId: 't1', previousRaw: RAW, fetchImpl: f, deleteImpl: f }), /Entwurfs-ID fehlt oder ist ungültig; nichts gelöscht/, `deleteCheckedDraft ${wo}`);
    assert.throws(() => checkServiceDraftsGet({ draftId: id, params: { format: 'raw' } }), /Entwurfs-ID ungültig/, `checkServiceDraftsGet ${wo}`);
    assert.throws(() => parseTargets({ drafts: [`${id}@alt1.0123456789ab`], apply: true }), /Stand aus dem Probelauf/, `parseTargets ${wo}`);
  }
  // Nachrichten- und Verlaufs-IDs so streng wie vorher
  assert.throws(() => parseTargets({ messages: ['s:1'] }), /Nachrichten-ID/);
  assert.throws(() => parseTargets({ drafts: ['r-1@s:1.0123456789ab'], apply: true }), /Stand aus dem Probelauf/);
  for (const p of ['messages/s:1', 'threads/s:1']) await assert.rejects(gmailGet({ ...o, path: p }), /nicht erlaubt/, p);
  for (const x of [{ messageId: 's:1', threadId: 't1' }, { messageId: 'm1', threadId: 's:1' }]) await assert.rejects(resolveDraftId({ ...o, ...x }), /Nachrichten-ID oder Verlaufs-ID ungültig/);
  // Versand bleibt gesperrt
  for (const p of ['drafts/send', 'drafts/s:1/send', 'drafts/s:1:send', 'drafts/send:1', 'drafts/s%3A1%2Fsend']) await assert.rejects(gmailPost({ ...o, path: p, body: {} }), { name: 'GmailSendBlockedError' }, p);
  assert.equal(rief, 0);
});

test('Längen: s: mit 198 Ziffern und führenden Nullen geht an jeder Prüfstelle; gmailPost nimmt alte IDs so lang wie vorher', async () => {
  const wege = [];
  const f = async (url, init) => { wege.push(`${init.method} ${new URL(url).pathname.split('/').at(-1)}`); return { ok: true, status: 200, json: async () => ({}) }; };
  for (const id of [`s:${'9'.repeat(198)}`, 's:007']) {
    const kodiert = id.replace(':', '%3A');
    assert.equal(parseTargets({ drafts: [`${id}@alt1.0123456789ab`], apply: true })[0].entwurfId, id);
    assert.equal(checkServiceDraftsGet({ draftId: id, params: { format: 'minimal' } }).path, `drafts/${id}`);
    wege.length = 0;
    await gmailPost({ token: 'T', mailbox: 'a@example.org', method: 'PUT', path: `drafts/${id}`, body: {}, fetchImpl: f });
    await serviceDraftDelete({ token: 'T', mailbox: 'a@example.org', draftId: id, deleteImpl: f });
    assert.deepEqual(wege, [`PUT ${kodiert}`, `DELETE ${kodiert}`]);
  }
  const lang = 'r'.repeat(201);
  wege.length = 0;
  await gmailPost({ token: 'T', mailbox: 'a@example.org', method: 'PUT', path: `drafts/${lang}`, body: {}, fetchImpl: f });
  assert.deepEqual(wege, [`PUT ${lang}`]);
});

test('ungültige Entwurfs-ID und anderer Verlauf: getrennte Meldungen, beide ändern nichts', async (t) => {
  for (const [name, eintrag, ja, nein] of [
    ['ungültige ID', { id: 's:1/x', message: { id: 'alt1', threadId: 't-1' } }, /Entwurfs-ID in unbekannter Form/, /anderen Verlauf/],
    ['anderer Verlauf', { id: ID, message: { id: 'alt1', threadId: 't-2' } }, /Entwurf liegt in einem anderen Verlauf/, /unbekannter Form/],
  ]) {
    const base = google({ mails: mails() });
    const geschrieben = [];
    const f = async (url, init = {}) => {
      if ((init.method ?? 'GET') !== 'GET' && String(url).includes('gmail')) geschrieben.push(url);
      return new URL(url).pathname.endsWith('/drafts') ? { ok: true, status: 200, json: async () => ({ drafts: [eintrag] }) } : base(url, init);
    };
    const { env, dir } = setup(t);
    const probe = await call(runMail, PROBE, { fetchImpl: f, env });
    assert.equal(probe.code, 4, name);
    assert.match(probe.json.entwuerfe[0].grund, ja, name);
    assert.doesNotMatch(probe.json.entwuerfe[0].grund, nein, name);
    const ersetzt = await call(runMail, ERSETZEN, { fetchImpl: f, env });
    assert.equal(ersetzt.code, 1, name);
    assert.match(ersetzt.err, ja, name);
    assert.match(ersetzt.err, /nichts geändert/, name);
    assert.doesNotMatch(ersetzt.err, nein, name);
    assert.deepEqual(geschrieben, [], name);
    const ordner = path.join(dir, '.local/state/access-mail/draft-backup');
    assert.deepEqual(fs.existsSync(ordner) ? fs.readdirSync(ordner) : [], [], name);
  }
});

test('Schutz gilt auch mit s:<Ziffern>: von Hand geändert → kein PUT, kein DELETE', async () => {
  const f = google({ mails: mails() });
  const token = await getDelegatedToken({ key: { ...SA_KEY, client_email: 'draft-id-schutz@p.iam.gserviceaccount.com' }, sub: BOX, scopes: ['https://www.googleapis.com/auth/gmail.compose'], fetchImpl: f, viaMailService: false });
  const alt = { token, expectedMailbox: BOX, messageId: 'alt1', previousRaw: Buffer.from('andere Fassung').toString('base64url'), fetchImpl: f };
  await assert.rejects(updateCheckedDraft({ ...alt, to: 'k@kunde.example', subject: 'Re: Frage', text: 'x', reply: { threadId: 't-1', inReplyTo: '<o@kunde.example>', references: '<o@kunde.example>' } }), /seit dem Lesen geändert.*nichts geändert$/);
  await assert.rejects(deleteCheckedDraft({ ...alt, draftId: ID, threadId: 't-1', deleteImpl: f }), /seit dem Lesen geändert.*nichts gelöscht$/);
  assert.equal(draftCalls(f).length, 0);
});
