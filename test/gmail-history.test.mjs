// Lesepfad `history` (Gmail history.list, v1.9.0, Story S41 im Repo support): nur IDs und Labels, nie Inhalte.
// Der Wächter verwirft alles außer historyId, nextPageToken und je Nachricht id, threadId, labelIds; erlaubt sind nur
// bekannte Parameter. Alle Daten erfunden.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { configureGmailGuard, gmailGet, GmailReadError } from '../src/gmail.js';

configureGmailGuard({ blockedLabel: 'agent-no-read' });
const A = { token: 'tok', mailbox: 'me' };

const msg = (id, extra = {}) => ({ id, threadId: `t${id}`, labelIds: ['INBOX'], snippet: 'GEHEIM Auszug', payload: { headers: [{ name: 'Subject', value: 'GEHEIM' }],
  body: { data: 'R0VIRUlN' } }, raw: 'R0VIRUlN', sizeEstimate: 12, internalDate: '1', historyId: '9', ...extra });

function fake(body, status = 200) {
  const log = [];
  const fetchImpl = async (url) => { log.push(url); return { ok: status < 400, status, json: async () => body }; };
  return { fetchImpl, log };
}
const BODY = {
  history: [
    { id: '11', messages: [msg('m1')], messagesAdded: [{ message: msg('m1') }], extra: 'GEHEIM' },
    { id: '12', messages: [msg('m2')], messagesDeleted: [{ message: msg('m2') }] },
    { id: '13', messages: [msg('m3')], labelsAdded: [{ message: msg('m3'), labelIds: ['Label_7'] }], labelsRemoved: [{ message: msg('m3'), labelIds: ['INBOX'] }] },
  ],
  historyId: '20',
  nextPageToken: 'p2',
  snippet: 'GEHEIM',
};

test('history: Lesepfad erlaubt, Antwort nur IDs und Labels (keine Inhalte, auch wenn Gmail sie schickte)', async () => {
  const f = fake(BODY);
  const r = await gmailGet({ ...A, path: 'history', params: { startHistoryId: '10', historyTypes: ['messageAdded', 'labelAdded'], maxResults: 500, pageToken: 'p1', labelId: 'INBOX' }, fetchImpl: f.fetchImpl });
  assert.ok(!/GEHEIM|snippet|payload|raw|R0VIRUlN|sizeEstimate|internalDate|extra/.test(JSON.stringify(r)), JSON.stringify(r));
  assert.deepEqual(r, {
    history: [
      { id: '11', messages: [{ id: 'm1', threadId: 'tm1', labelIds: ['INBOX'] }], messagesAdded: [{ message: { id: 'm1', threadId: 'tm1', labelIds: ['INBOX'] } }] },
      { id: '12', messages: [{ id: 'm2', threadId: 'tm2', labelIds: ['INBOX'] }], messagesDeleted: [{ message: { id: 'm2', threadId: 'tm2', labelIds: ['INBOX'] } }] },
      { id: '13', messages: [{ id: 'm3', threadId: 'tm3', labelIds: ['INBOX'] }],
        labelsAdded: [{ message: { id: 'm3', threadId: 'tm3', labelIds: ['INBOX'] }, labelIds: ['Label_7'] }],
        labelsRemoved: [{ message: { id: 'm3', threadId: 'tm3', labelIds: ['INBOX'] }, labelIds: ['INBOX'] }] },
    ],
    historyId: '20',
    nextPageToken: 'p2',
  });
  assert.equal(f.log.length, 1, 'ein Abruf, keine Label-Prüfung nötig (kein Inhalt)');
  const u = new URL(f.log[0]);
  assert.match(u.pathname, /\/users\/me\/history$/);
  assert.equal(u.searchParams.get('startHistoryId'), '10');
  assert.deepEqual(u.searchParams.getAll('historyTypes'), ['messageAdded', 'labelAdded']);
});

test('history: leere Antwort und fields bleiben erlaubt; fields kann den Filter nicht umgehen', async () => {
  assert.deepEqual(await gmailGet({ ...A, path: 'history', params: { startHistoryId: '10' }, fetchImpl: fake({ historyId: '10' }).fetchImpl }), { historyId: '10' });
  const r = await gmailGet({ ...A, path: 'history', params: { startHistoryId: '10', fields: 'history(messages(id,snippet)),historyId,nextPageToken' }, fetchImpl: fake(BODY).fetchImpl });
  assert.ok(!/GEHEIM|snippet/.test(JSON.stringify(r)));
});

test('history: nur bekannte Parameter und Werte; startHistoryId Pflicht und nur Ziffern', async () => {
  const f = fake(BODY);
  for (const params of [{}, { startHistoryId: '1 OR 2' }, { startHistoryId: '10', format: 'full' }, { startHistoryId: '10', q: 'x' },
    { startHistoryId: '10', historyTypes: ['messageAdded', 'all'] }, { startHistoryId: '10', labelId: '../x' }, { startHistoryId: '10', maxResults: 'viele' },
    { startHistoryId: '10', metadataHeaders: ['Subject'] }]) {
    await assert.rejects(gmailGet({ ...A, path: 'history', params, fetchImpl: f.fetchImpl }), (e) => e instanceof GmailReadError && /history/.test(e.message), JSON.stringify(params));
  }
  assert.equal(f.log.length, 0, 'abgelehnt vor jedem Abruf');
});

test('history: kaputte Antwort → Fehler statt halbem Ergebnis; 404 behält den Status (historyId abgelaufen)', async () => {
  for (const body of [{ history: {} , historyId: '1' }, { history: [null], historyId: '1' }, { history: [{ messagesAdded: [{ message: { id: 1, threadId: 't' } }] }], historyId: '1' },
    { history: [{ messagesAdded: { message: { id: 'm', threadId: 't' } } }], historyId: '1' }, { history: [{ labelsAdded: [{ message: { id: 'm', threadId: 't' }, labelIds: 'INBOX' }] }], historyId: '1' }]) {
    await assert.rejects(gmailGet({ ...A, path: 'history', params: { startHistoryId: '1' }, fetchImpl: fake(body).fetchImpl }), GmailReadError, JSON.stringify(body));
  }
  await assert.rejects(gmailGet({ ...A, path: 'history', params: { startHistoryId: '1' }, fetchImpl: fake({ error: { message: 'Requested entity was not found.' } }, 404).fetchImpl }),
    (e) => e instanceof GmailReadError && e.status === 404);
});

test('history: nur genau dieser Pfad (kein Unterpfad, kein ? oder #)', async () => {
  const f = fake(BODY);
  for (const path of ['history/1', 'history?startHistoryId=1', 'history#x', 'historyx']) {
    await assert.rejects(gmailGet({ ...A, path, params: { startHistoryId: '1' }, fetchImpl: f.fetchImpl }), /nicht erlaubt/, path);
  }
  assert.equal(f.log.length, 0);
});

// --- Codex R1 ----------------------------------------------------------------------------------------------------------

test('Codex R1 B1: Fehlertext von Gmail (kann Betreff tragen) kommt nie heraus, Status bleibt', async () => {
  const f = fake({ error: { message: 'Invalid: Subject GEHEIM Authorization: Bearer abc' } }, 400);
  await assert.rejects(gmailGet({ ...A, path: 'history', params: { startHistoryId: '1' }, fetchImpl: f.fetchImpl }),
    (e) => e instanceof GmailReadError && e.status === 400 && !/GEHEIM|Bearer|Invalid/.test(e.message) && /history/.test(e.message));
});

test('Codex R1 B2: Seitentoken der Antwort nur wie ein gültiger Eingabe-Token', async () => {
  for (const nextPageToken of ['Subject: GEHEIM\nAuthorization: x', 'a b', 'x'.repeat(513), 5]) {
    await assert.rejects(gmailGet({ ...A, path: 'history', params: { startHistoryId: '1' }, fetchImpl: fake({ historyId: '2', nextPageToken }).fetchImpl }), GmailReadError, String(nextPageToken));
  }
});

test('Codex R1 B3: Typen und Listen streng (verschachtelt, Boolean, Objekt, Lücken, maxResults > 500)', async () => {
  const f = fake(BODY);
  const holes = new Array(1);
  for (const params of [{ startHistoryId: [['10']] }, { startHistoryId: '10', labelId: true }, { startHistoryId: '10', fields: {} },
    { startHistoryId: '10', historyTypes: holes }, { startHistoryId: '10', historyTypes: [] }, { startHistoryId: '10', maxResults: 999 },
    { startHistoryId: '10', maxResults: 0 }, { startHistoryId: true }, { startHistoryId: 1.5 }, { startHistoryId: '10', fields: 'a\nb' }]) {
    await assert.rejects(gmailGet({ ...A, path: 'history', params, fetchImpl: f.fetchImpl }), (e) => e instanceof GmailReadError && /history/.test(e.message), String(Object.values(params)));
  }
  assert.equal(f.log.length, 0);
  await gmailGet({ ...A, path: 'history', params: { startHistoryId: 10, maxResults: 500 }, fetchImpl: f.fetchImpl });
  assert.equal(new URL(f.log[0]).searchParams.get('startHistoryId'), '10');
});

test('Codex R1 Nice: Teilantwort wie mit fields der Support-App (nur messagesAdded/…/message(id,threadId)) geht durch', async () => {
  const body = { history: [{ messagesAdded: [{ message: { id: 'm1', threadId: 't1' } }] }, { labelsRemoved: [{ message: { id: 'm2', threadId: 't2' } }] }], historyId: '7' };
  // labelsRemoved ohne labelIds: fields kann sie weglassen; ohne labelIds kein Feld (nicht erfunden)
  const r = await gmailGet({ ...A, path: 'history', params: { startHistoryId: '1', fields: 'history(messagesAdded/message(id,threadId)),historyId,nextPageToken' }, fetchImpl: fake(body).fetchImpl });
  assert.deepEqual(r, { history: [{ messagesAdded: [{ message: { id: 'm1', threadId: 't1' } }] }, { labelsRemoved: [{ message: { id: 'm2', threadId: 't2' } }] }], historyId: '7' });
});

test('Codex R1 Nice: numerische historyId nur als sichere ganze Zahl', async () => {
  await assert.rejects(gmailGet({ ...A, path: 'history', params: { startHistoryId: '1' }, fetchImpl: fake({ historyId: 2 ** 60 }).fetchImpl }), GmailReadError);
  assert.equal((await gmailGet({ ...A, path: 'history', params: { startHistoryId: '1' }, fetchImpl: fake({ historyId: 42 }).fetchImpl })).historyId, '42');
});

test('Codex R1 Nice: gesperrte ID in history sichtbar, ihr Inhalt bleibt gesperrt', async () => {
  const log = [];
  const fetchImpl = async (url) => {
    log.push(url);
    const p = new URL(url).pathname.split('/').slice(5).join('/');
    const body = p === 'history' ? { history: [{ messagesAdded: [{ message: { id: 'm9', threadId: 't9', labelIds: ['Label_7'] } }] }], historyId: '3' }
      : p === 'labels' ? { labels: [{ id: 'INBOX', name: 'INBOX' }, { id: 'Label_7', name: 'agent-no-read' }] }
        : { id: 'm9', labelIds: ['Label_7'], payload: { secret: 'INHALT' } };
    return { ok: true, status: 200, json: async () => body };
  };
  const h = await gmailGet({ ...A, path: 'history', params: { startHistoryId: '1' }, fetchImpl });
  assert.equal(h.history[0].messagesAdded[0].message.id, 'm9');
  await assert.rejects(gmailGet({ ...A, path: 'messages/m9', params: { format: 'full' }, fetchImpl }), /gesperrt/);
});

// --- reviewer S41 ------------------------------------------------------------------------------------------------------

test('reviewer Nr. 1: fields ohne nextPageToken oder historyId abgelehnt (sonst still abgeschnittene Liste)', async () => {
  const f = fake(BODY);
  for (const fields of ['history,historyId', 'history,nextPageToken', 'history']) {
    await assert.rejects(gmailGet({ ...A, path: 'history', params: { startHistoryId: '1', fields }, fetchImpl: f.fetchImpl }), /Parameter fields/, fields);
  }
  assert.equal(f.log.length, 0);
});

test('reviewer Nr. 3/4: 404 und 403 ohne Gmail-Text, scope bleibt; 200 ohne JSON = „Antwort unvollständig“', async () => {
  await assert.rejects(gmailGet({ ...A, path: 'history', params: { startHistoryId: '1' }, fetchImpl: fake({ error: { message: 'Not found GEHEIM' } }, 404).fetchImpl }),
    (e) => e.status === 404 && !/GEHEIM|Not found/.test(e.message));
  await assert.rejects(gmailGet({ ...A, path: 'history', params: { startHistoryId: '1' }, fetchImpl: fake({ error: { message: 'Request had insufficient authentication scopes GEHEIM' } }, 403).fetchImpl }),
    (e) => e.status === 403 && e.scope === true && !/GEHEIM|insufficient/.test(e.message));
  const kaputt = async () => ({ ok: true, status: 200, json: async () => { throw new SyntaxError('x'); } });
  await assert.rejects(gmailGet({ ...A, path: 'history', params: { startHistoryId: '1' }, fetchImpl: kaputt }), /history\): Antwort unvollständig$/);
});

test('reviewer Nr. 4: ungültige labelIds an einer Nachricht → Fehler', async () => {
  for (const labelIds of ['INBOX', ['IN BOX'], [1]]) {
    const body = { history: [{ messagesAdded: [{ message: { id: 'm1', threadId: 't1', labelIds } }] }], historyId: '2' };
    await assert.rejects(gmailGet({ ...A, path: 'history', params: { startHistoryId: '1' }, fetchImpl: fake(body).fetchImpl }), /labelIds ungültig/, JSON.stringify(labelIds));
  }
});
