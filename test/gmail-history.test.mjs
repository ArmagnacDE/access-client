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
  const r = await gmailGet({ ...A, path: 'history', params: { startHistoryId: '10', fields: 'history(messages(id,snippet)),historyId' }, fetchImpl: fake(BODY).fetchImpl });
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
