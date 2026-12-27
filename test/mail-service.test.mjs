// Mail-Entwurfsdienst (S560 „Mail-Entwurfsdienst ohne Senden“, Board F754 b): Der Dienst hält den Schlüssel des Dienstkontos,
// Aufrufer sprechen ihn über einen lokalen Unix-Socket an. Er kennt nur Lesen (mit Sperre für Sicherheitsmails), Entwürfe
// anlegen, ändern und löschen (höchstens 5 je Minute); Senden, Weiterleiten, Filter, Einstellungen, Delegierung, Labels
// ändern und Mails löschen gibt es nicht. Jeder Aufruf steht im Protokoll.
// Ohne Netz: Google ist die Attrappe aus helpers/google-mail-fake.mjs, der Socket liegt im Test-Ordner.

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { google, DOM, SA_KEY, COMPOSE, READONLY, setup } from './helpers/google-mail-fake.mjs';
import { tmpDir } from './helpers/tmpdir.mjs';
import { configureGmailGuard, createCheckedDraft, deleteCheckedDraft, draftExists, getMessage, gmailGet, listMessageIds, updateCheckedDraft, GmailBlockedError, GmailReadError } from '../src/gmail.js';
import { run as mailGuard } from '../src/mail-guard-cli.js';
import { run as runMail } from '../src/mail/cli.js';
import { AccessReadError } from '../src/read/accounts.js';
import { getDelegatedToken } from '../src/google-auth.js';
import { MAIL_SERVICE_TOKEN, mailServiceFetch } from '../src/mail-service/client.js';
import { createMailService, validateServiceConfig } from '../src/mail-service/server.js';

configureGmailGuard({ blockedLabel: 'agent-no-read', requireLabel: true, blockSecurityContent: true });

const BOX = `hello@${DOM}`;
const MAILS = {
  m1: { labels: ['INBOX'], headers: { From: 'kunde@example.com', To: BOX, Subject: 'Frage zur Bestellung', 'Message-ID': '<m1@x>' }, body: { mimeType: 'text/plain', body: { data: Buffer.from('Hallo').toString('base64url') } } },
  s1: { labels: ['INBOX', 'Label_S'], headers: { From: 'no-reply@accounts.google.com', To: BOX, Subject: 'Sicherheitscode 123456' } },
};

let nr = 0;
async function start(t, { mails = MAILS, limits, statePath = null } = {}) {
  const dir = tmpDir('mail-service-', t);
  const sock = path.join(dir, 'sessions.sock');
  const g = google({ mails });
  const audit = [];
  // je Test ein eigener Schlüssel: der Token-Cache in google-auth.js gilt je Schlüssel, die Attrappe kennt nur ihre Tokens
  const key = { ...SA_KEY, client_email: `mail-test-${++nr}@p.iam.gserviceaccount.com` };
  const config = validateServiceConfig({ domains: [DOM], blockedLabel: 'agent-no-read', requireLabel: true, blockSecurityContent: true, ...(limits ? { draftDeletes: limits } : {}) });
  const tokenRufe = [];
  const svc = createMailService({
    config,
    statePath,
    getToken: (mailbox, scope) => tokenRufe.push(scope) && getDelegatedToken({ key, sub: mailbox, scopes: [scope], fetchImpl: g, viaMailService: false }),
    fetchImpl: g,
    deleteImpl: g,
    audit: (e) => audit.push(e),
  });
  const server = http.createServer((req, res) => svc.handle(req, res, { socket: 'sessions' }));
  await new Promise((ok) => server.listen(sock, ok));
  t.after(() => new Promise((ok) => { server.close(ok); server.closeAllConnections(); }));
  const alt = process.env.ACCESS_MAIL_SERVICE;
  process.env.ACCESS_MAIL_SERVICE = sock;
  t.after(() => { if (alt === undefined) delete process.env.ACCESS_MAIL_SERVICE; else process.env.ACCESS_MAIL_SERVICE = alt; });
  return { sock, g, audit, tokenRufe };
}

/** Rohe Anfrage an den Socket, an der Client-Hülle vorbei (wie ein fehlerhaftes oder böswilliges Programm). */
function roh(sock, method, p, body) {
  return new Promise((ok, fehler) => {
    const req = http.request({ socketPath: sock, agent: false, method, path: p, headers: { 'Content-Type': 'application/json', Authorization: 'Bearer gestohlen' } }, (res) => {
      let t = ''; res.on('data', (c) => { t += c; }); res.on('end', () => ok({ status: res.statusCode, body: t }));
    });
    req.on('error', fehler);
    req.end(body == null ? undefined : JSON.stringify(body));
  });
}
const gmailAufrufe = (g) => g.log.filter((c) => c.host === 'gmail.googleapis.com');
const U = (mb, rest) => `/gmail/v1/users/${encodeURIComponent(mb)}/${rest}`;

test('Client: mit ACCESS_MAIL_SERVICE gibt getDelegatedToken für Gmail-Scopes den Dienst-Token, ohne den Schlüssel zu lesen', async (t) => {
  const { g } = await start(t);
  const tok = await getDelegatedToken({ datei: '/gibt/es/nicht.json', sub: BOX, scopes: [COMPOSE] });
  assert.equal(tok, MAIL_SERVICE_TOKEN);
  assert.equal(await getDelegatedToken({ datei: '/gibt/es/nicht.json', sub: BOX, scopes: [READONLY] }), MAIL_SERVICE_TOKEN);
  assert.equal(g.log.length, 0, 'kein Aufruf bei Google');
  // andere Dienste (Drive, Sheets) bleiben beim eigenen Schlüssel: ohne Datei Fehler wie bisher
  await assert.rejects(getDelegatedToken({ datei: '/gibt/es/nicht.json', sub: BOX, scopes: ['https://www.googleapis.com/auth/drive.readonly'] }), /nicht lesbar|ENOENT/);
});

test('Ende-zu-Ende: Entwurf anlegen und Lesen laufen über den Dienst, der Token bleibt im Dienst', async (t) => {
  const { g, audit } = await start(t);
  const r = await createCheckedDraft({ token: MAIL_SERVICE_TOKEN, expectedMailbox: BOX, to: 'kunde@example.com', subject: 'Antwort', text: 'Hallo' });
  assert.match(r.draftId, /\S/);
  assert.equal(r.mailbox, BOX);
  const ids = await listMessageIds({ token: MAIL_SERVICE_TOKEN, mailbox: BOX, q: 'from:kunde@example.com' });
  assert.ok(Array.isArray(ids.ids));
  const m = await getMessage({ token: MAIL_SERVICE_TOKEN, mailbox: BOX, id: 'm1', format: 'metadata' });
  assert.equal(m.id, 'm1');
  // bei Google kam nur der echte Token des Dienstes an, nie der Platzhalter des Aufrufers
  for (const c of gmailAufrufe(g)) assert.ok(!String(c.url).includes(MAIL_SERVICE_TOKEN));
  assert.ok(audit.some((e) => e.method === 'POST' && e.route === 'drafts' && e.mailbox === BOX && e.status === 200 && e.socket === 'sessions'));
  assert.ok(audit.every((e) => typeof e.time === 'string' && !('body' in e) && !('q' in e)), 'Protokoll ohne Inhalte und ohne Suchtext');
});

test('Senden und alles außer Lesen und Entwürfen lehnt der Dienst ab, ohne Google zu fragen', async (t) => {
  const { sock, g, audit } = await start(t);
  const raw = Buffer.from('To: x@example.com\r\nSubject: s\r\n\r\nt').toString('base64url');
  const verboten = [
    ['POST', 'messages/send', { raw }],
    ['POST', 'drafts/send', { id: 'd1' }],
    ['POST', 'messages', { raw }],
    ['POST', 'messages/import', { raw }],
    ['POST', 'messages/m1/modify', { removeLabelIds: ['Label_S'] }],
    ['POST', 'messages/batchModify', { ids: ['s1'], removeLabelIds: ['Label_S'] }],
    ['POST', 'messages/m1/trash', null],
    ['DELETE', 'messages/m1', null],
    ['POST', 'threads/t-m1/modify', { removeLabelIds: ['INBOX'] }],
    ['GET', 'settings/filters', null],
    ['POST', 'settings/filters', { criteria: { from: 'x' }, action: { forward: 'a@b.c' } }],
    ['POST', 'settings/forwardingAddresses', { forwardingEmail: 'a@b.c' }],
    ['PUT', 'settings/autoForwarding', { enabled: true }],
    ['POST', 'settings/delegates', { delegateEmail: 'a@b.c' }],
    ['GET', 'settings/sendAs', null],
    ['POST', 'labels', { name: 'neu' }],
    ['DELETE', 'labels/Label_S', null],
    ['PATCH', 'drafts/d1', { message: { raw } }],
    ['POST', 'drafts%2Fsend', { id: 'd1' }],
    ['POST', 'drafts/d1/../send', { id: 'd1' }],
    ['POST', 'stop', null],
    ['POST', 'watch', { topicName: 'x' }],
  ];
  for (const [method, rest, body] of verboten) {
    const r = await roh(sock, method, U(BOX, rest), body);
    assert.ok(r.status === 403 || r.status === 405 || r.status === 400, `${method} ${rest}: ${r.status}`);
  }
  // Batch- und Upload-Wege und fremde Pfade gibt es nicht
  for (const p of ['/batch/gmail/v1', '/upload/gmail/v1/users/x/messages/send', '/gmail/v1/users/me/messages/send', '/']) {
    const r = await roh(sock, 'POST', p, { raw });
    assert.ok(r.status >= 400 && r.status < 500, `${p}: ${r.status}`);
  }
  assert.equal(gmailAufrufe(g).length, 0, 'Google wurde nie gefragt');
  assert.equal(g.log.length, 0, 'nicht einmal ein Token geholt');
  assert.ok(audit.length >= verboten.length && audit.every((e) => e.status >= 400));
});

test('Postfach außerhalb der Domains und „me“ lehnt der Dienst ab', async (t) => {
  const { sock, g } = await start(t);
  for (const mb of ['me', 'fremd@example.com', `hello@${DOM}.evil.org`, 'hello']) {
    const r = await roh(sock, 'GET', U(mb, 'profile'));
    assert.equal(r.status, 403, mb);
  }
  assert.equal(g.log.length, 0);
});

test('Sicherheitsmails bleiben auch an der Client-Hülle vorbei gesperrt (Prüfung im Dienst)', async (t) => {
  const { sock, g } = await start(t);
  const r = await roh(sock, 'GET', U(BOX, 'messages/s1?format=full'));
  assert.equal(r.status, 403);
  assert.doesNotMatch(r.body, /123456/);
  const v = await roh(sock, 'GET', U(BOX, 'threads/t-s1?format=full'));
  assert.equal(v.status, 403);
  // Suche: der Dienst hängt den Ausschluss selbst an, auch wenn der Aufrufer ihn weglässt
  const s = await roh(sock, 'GET', U(BOX, 'messages?q=Sicherheitscode'));
  assert.equal(s.status, 200);
  const suche = g.log.filter((c) => c.host === 'gmail.googleapis.com' && c.path.endsWith('/messages')).at(-1);
  assert.match(suche.q.q, /^\(Sicherheitscode\) -label:agent-no-read /, 'Ausschluss vom Dienst angehängt');
  // Entwurfsliste nur als IDs: der Dienst setzt fields selbst
  const d = await roh(sock, 'GET', U(BOX, 'drafts?fields=drafts(id,message(raw))&maxResults=10'));
  assert.equal(d.status, 200);
  // drafts/<id> nur in den Formen der Hülle (raw zur Prüfung vor dem Ersetzen, minimal), nie full
  const f = await roh(sock, 'GET', U(BOX, 'drafts/d1?format=full'));
  assert.equal(f.status, 400);
});

test('Entwürfe löschen: höchstens 5 je Minute je Socket, danach 429 ohne Aufruf bei Google', async (t) => {
  const mails = { ...MAILS };
  for (let i = 1; i <= 7; i++) mails[`e${i}`] = { labels: ['DRAFT'], headers: { To: 'x@example.com', Subject: `E${i}` }, raw: 'eA', draftId: `d${i}` };
  const { sock, g } = await start(t, { mails });
  const st = [];
  for (let i = 1; i <= 7; i++) st.push((await roh(sock, 'DELETE', U(BOX, `drafts/d${i}`))).status);
  assert.deepEqual(st.slice(0, 5).map((s) => s < 300), [true, true, true, true, true], st.join(','));
  assert.deepEqual(st.slice(5), [429, 429]);
  assert.equal(gmailAufrufe(g).filter((c) => c.method === 'DELETE').length, 5);
});

test('Entwurf anlegen: nur die Form der Hülle (message.raw, threadId), sonst 400', async (t) => {
  const { sock, g } = await start(t);
  const raw = Buffer.from('To: x@example.com\r\nSubject: s\r\n\r\nt').toString('base64url');
  for (const body of [{ message: { raw }, send: true }, { message: { raw, labelIds: ['SENT'] } }, { raw }, null, { message: { raw: 42 } }]) {
    const r = await roh(sock, 'POST', U(BOX, 'drafts'), body);
    assert.equal(r.status, 400, JSON.stringify(body));
  }
  assert.equal(gmailAufrufe(g).length, 0);
  const ok = await roh(sock, 'POST', U(BOX, 'drafts'), { message: { raw } });
  assert.equal(ok.status, 200);
});

test('Client: fehlt der Dienst, scheitert der Aufruf, kein Rückfall auf Google', async (t) => {
  const dir = tmpDir('mail-service-weg-', t);
  const alt = process.env.ACCESS_MAIL_SERVICE;
  process.env.ACCESS_MAIL_SERVICE = path.join(dir, 'fehlt.sock');
  t.after(() => { if (alt === undefined) delete process.env.ACCESS_MAIL_SERVICE; else process.env.ACCESS_MAIL_SERVICE = alt; });
  let rief = 0;
  const fetchImpl = async () => { rief++; return { ok: true, status: 200, json: async () => ({}) }; };
  await assert.rejects(getMessage({ token: MAIL_SERVICE_TOKEN, mailbox: BOX, id: 'm1', fetchImpl }), GmailReadError);
  assert.equal(rief, 0, 'nie direkt an Google');
});

test('Client: mailServiceFetch nimmt nur Gmail-Pfade und folgt keiner Weiterleitung', async (t) => {
  const dir = tmpDir('mail-service-umleitung-', t);
  const sock = path.join(dir, 'x.sock');
  const server = http.createServer((req, res) => { res.writeHead(307, { Location: 'https://example.com/' }); res.end(); });
  await new Promise((ok) => server.listen(sock, ok));
  t.after(() => new Promise((ok) => { server.close(ok); server.closeAllConnections(); }));
  await assert.rejects(mailServiceFetch('https://www.googleapis.com/drive/v3/files', {}, { socket: sock }), /nur Gmail/);
  const r = await mailServiceFetch(`https://gmail.googleapis.com${U(BOX, 'profile')}`, { method: 'GET' }, { socket: sock });
  assert.equal(r.status, 307);
  assert.equal(r.ok, false);
});

test('Konfiguration des Dienstes: Pflichtfelder, keine unbekannten Felder', () => {
  assert.throws(() => validateServiceConfig({}), /domains/);
  assert.throws(() => validateServiceConfig({ domains: [DOM], blockedLabel: 'agent-no-read', send: true }), /unbekannt/);
  assert.throws(() => validateServiceConfig({ domains: [DOM], blockedLabel: 'agent-no-read', draftDeletes: { perMinute: 50 } }), /perMinute/);
  const c = validateServiceConfig({ domains: [DOM], blockedLabel: 'agent-no-read' });
  assert.equal(c.draftDeletes.perMinute, 5);
  assert.equal(c.requireLabel, true);
  assert.equal(c.blockSecurityContent, true);
});

// --- Codex S560 B1–B5: je behobener Blocker ein Test, gegen 42ef602 rot ---------------------------------------------

test('B1: Entwurf ersetzen und geprüft löschen gehen über den Dienst (Label-Liste mit Lese-Token)', async (t) => {
  const { g } = await start(t);
  const r = await createCheckedDraft({ token: MAIL_SERVICE_TOKEN, expectedMailbox: BOX, to: 'kunde@example.com', subject: 'Antwort', text: 'Hallo' });
  const raw1 = (await gmailGet({ token: MAIL_SERVICE_TOKEN, mailbox: BOX, path: `messages/${r.messageId}`, params: { format: 'raw' } })).raw;
  const u = await updateCheckedDraft({ token: MAIL_SERVICE_TOKEN, expectedMailbox: BOX, messageId: r.messageId, previousRaw: raw1, to: 'kunde@example.com', subject: 'Antwort', text: 'Hallo neu', standaloneThreadId: r.threadId });
  assert.equal(u.draftId, r.draftId);
  const raw2 = (await gmailGet({ token: MAIL_SERVICE_TOKEN, mailbox: BOX, path: `messages/${u.messageId}`, params: { format: 'raw' } })).raw;
  const d = await deleteCheckedDraft({ token: MAIL_SERVICE_TOKEN, expectedMailbox: BOX, draftId: u.draftId, messageId: u.messageId, threadId: u.threadId, previousRaw: raw2 });
  assert.equal(d.draftId, r.draftId);
  assert.equal(gmailAufrufe(g).filter((c) => c.method === 'DELETE').length, 1);
});

test('B2: „gibt es nicht“ und „gesperrt“ kommen beim Aufrufer an wie ohne Dienst', async (t) => {
  await start(t);
  assert.equal(await draftExists({ token: MAIL_SERVICE_TOKEN, mailbox: BOX, draftId: 'gibtsnicht' }), false);
  await assert.rejects(getMessage({ token: MAIL_SERVICE_TOKEN, mailbox: BOX, id: 's1', format: 'metadata' }), (e) => e instanceof GmailBlockedError && e.blocked === true);
});

test('B3: abgelehnte Parameter holen keinen Token', async (t) => {
  const { sock, tokenRufe } = await start(t);
  for (const p of ['drafts/d1?format=full', 'drafts?q=x', 'drafts?maxResults=9999', 'messages?q=(offen', 'messages?q=a&q=b']) {
    const r = await roh(sock, 'GET', U(BOX, p));
    assert.equal(r.status, 400, p);
  }
  assert.deepEqual(tokenRufe, []);
});

test('B4: höchstens 50 Löschungen je Tag, und der Zähler übersteht einen Neustart', async (t) => {
  assert.throws(() => validateServiceConfig({ domains: [DOM], blockedLabel: 'agent-no-read', draftDeletes: { perDay: 51 } }), /perDay/);
  const dir = tmpDir('mail-service-zaehler-', t);
  const statePath = path.join(dir, 'draft-deletes.json');
  const mails = { ...MAILS };
  for (let i = 1; i <= 3; i++) mails[`e${i}`] = { labels: ['DRAFT'], headers: { To: 'x@example.com', Subject: `E${i}` }, raw: 'eA', draftId: `d${i}` };
  const limits = { perMinute: 2, perDay: 2 };
  const a = await start(t, { mails, limits, statePath });
  assert.equal((await roh(a.sock, 'DELETE', U(BOX, 'drafts/d1'))).status, 204);
  assert.equal((await roh(a.sock, 'DELETE', U(BOX, 'drafts/d2'))).status, 204);
  const b = await start(t, { mails, limits, statePath });   // neuer Dienst, gleicher Zähler
  assert.equal((await roh(b.sock, 'DELETE', U(BOX, 'drafts/d3'))).status, 429);
  assert.equal(gmailAufrufe(b.g).filter((c) => c.method === 'DELETE').length, 0);
});

test('B5: mail-guard bricht mit ACCESS_MAIL_SERVICE klar ab, ohne Anfrage', async (t) => {
  const dir = tmpDir('mail-service-guard-', t);
  let rief = 0; let fehler = '';
  const code = await mailGuard(['check', '--key', '/nirgends/sa.json', '--label', 'agent-no-read', '--mailbox', BOX, '--state-dir', dir],
    { fetchImpl: async () => { rief++; return { ok: false, status: 401, json: async () => ({}) }; }, env: { ACCESS_MAIL_SERVICE: path.join(dir, 'x.sock') }, log: () => {}, err: (m) => { fehler += m; } });
  assert.equal(code, 1);
  assert.match(fehler, /Mail-Entwurfsdienst/);
  assert.equal(rief, 0);
});

// --- Fable S560 (Prüfung der Fixes): je Fall ein Test, gegen bad7dfc rot -------------------------------------------

test('Fable: Ersetzen zählt in die Grenze wie Löschen (kein unbegrenztes Überschreiben)', async (t) => {
  const mails = { ...MAILS };
  for (let i = 1; i <= 3; i++) mails[`e${i}`] = { labels: ['DRAFT'], headers: { To: 'x@example.com', Subject: `E${i}` }, raw: 'eA', draftId: `d${i}` };
  const { sock, g } = await start(t, { mails, limits: { perMinute: 1, perDay: 1 } });
  const raw = Buffer.from('To: x@example.com\r\nSubject: s\r\n\r\n').toString('base64url');
  assert.equal((await roh(sock, 'PUT', U(BOX, 'drafts/d1'), { id: 'd1', message: { raw } })).status, 200);
  assert.equal((await roh(sock, 'PUT', U(BOX, 'drafts/d2'), { id: 'd2', message: { raw } })).status, 429);
  assert.equal((await roh(sock, 'DELETE', U(BOX, 'drafts/d3'))).status, 429);
  assert.equal(gmailAufrufe(g).filter((c) => c.method === 'PUT' || c.method === 'DELETE').length, 1);
});

test('Fable: Entwurf zu einer Sicherheitsmail (Merkmale ohne Label) kommt über drafts/<id> nicht heraus', async (t) => {
  const mails = { ...MAILS, c1: { labels: ['DRAFT'], headers: { From: 'no-reply@accounts.google.com', To: BOX, Subject: 'Sicherheitscode 123456' }, raw: Buffer.from('Code 123456').toString('base64url'), draftId: 'dc1' } };
  const { sock } = await start(t, { mails });
  const r = await roh(sock, 'GET', U(BOX, 'drafts/dc1?format=raw'));
  assert.equal(r.status, 403, r.body);
  assert.doesNotMatch(r.body, /MTIzNDU2|Q29kZS/);
  assert.equal((await roh(sock, 'GET', U(BOX, 'drafts/dc1?format=minimal'))).status, 200);
});

test('Fable: history-Parameter werden vor dem Token geprüft', async (t) => {
  const { sock, tokenRufe } = await start(t);
  const r = await roh(sock, 'GET', U(BOX, 'history?labelId=x&startHistoryId=1'));
  assert.equal(r.status, 400);
  assert.deepEqual(tokenRufe, []);
});

test('Fable: Zählerdatei in falscher Form sperrt das Löschen (nie leerer Zähler)', async (t) => {
  const dir = tmpDir('mail-service-zaehler-form-', t);
  const statePath = path.join(dir, 'draft-deletes.json');
  const mails = { ...MAILS, e1: { labels: ['DRAFT'], headers: { To: 'x@example.com', Subject: 'E1' }, raw: 'eA', draftId: 'd1' } };
  for (const roh_ of ['null', '[]', '5', '{"sascha":"x"}', '{"sessions":[1,"a"]}']) {
    fs.writeFileSync(statePath, roh_);
    const { sock, g } = await start(t, { mails, statePath });
    assert.equal((await roh(sock, 'DELETE', U(BOX, 'drafts/d1'))).status, 503, roh_);
    assert.equal(gmailAufrufe(g).filter((c) => c.method === 'DELETE').length, 0, roh_);
  }
});

test('Fable: gmail-setup und Filter-Aufräumen brechen mit dem Platzhalter klar ab, ohne Anfrage', async () => {
  const { readMailSettings, planSecurityLabel } = await import('../src/gmail-setup.js');
  let rief = 0;
  const fetchImpl = async () => { rief++; return { ok: false, status: 401, json: async () => ({}) }; };
  await assert.rejects(readMailSettings({ token: MAIL_SERVICE_TOKEN, mailbox: BOX, fetchImpl }), /Mail-Entwurfsdienst/);
  await assert.rejects(planSecurityLabel({ labelsToken: MAIL_SERVICE_TOKEN, filtersToken: MAIL_SERVICE_TOKEN, mailbox: BOX, label: 'agent-no-read', fetchImpl }), /Mail-Entwurfsdienst/);
  assert.equal(rief, 0);
});

// Über den Dienst geht der schreibende Aufruf an fetchImpl vorbei; der Merker muss ihn trotzdem sehen.
test('S361: access-mail draft über den Dienst: usage-Fehler nach dem Absenden ist Exit 1 mit „NICHT wiederholen“', async (t) => {
  const { g } = await start(t);
  const { env } = setup(t);
  let err = '';
  const code = await runMail(['draft', '--from', 'hello', '--to', 'kunde@example.com', '--subject', 's', '--body', 'b'], {
    env, fetchImpl: async () => { throw new Error('am Dienst vorbei'); },
    stdout: { write: () => { throw new AccessReadError('nach dem Absenden', { usage: true }); } }, stderr: { write: (x) => { err += x; } },
  });
  assert.deepEqual(gmailAufrufe(g).filter((c) => c.method !== 'GET').map((c) => c.method), ['POST'], 'Entwurf ist angelegt');
  assert.equal(code, 1, err.split('\n')[0]);
  assert.match(err, /NICHT wiederholen/);
});
