// S43 (access-client: Lesepfad history im Wächter): users.history.list ist lesbar, aber nur als reine IDs.
// Der Wächter erzwingt `fields` und baut die Antwort neu auf (nur Verlauf-, Nachrichten- und Verlaufs-IDs, historyId,
// nextPageToken); was Google trotzdem an Inhalt mitliefert (snippet, payload, labelIds, raw, headers), kommt nie heraus.
// Mails selbst (messages.get, threads.get) bleiben wie bisher gesperrt, auch wenn ihre ID in der Verlaufsliste steht.
// Alle Daten erfunden.
import test from 'node:test';
import assert from 'node:assert/strict';
import { configureGmailGuard, gmailGet, getMessage, GmailBlockedError, GmailReadError, GMAIL_PATH_NOT_ALLOWED, GMAIL_PARAM_NOT_ALLOWED, GMAIL_HISTORY_INVALID, HISTORY_FIELDS } from '../src/gmail.js';

configureGmailGuard({ blockedLabel: 'agent-no-read' });
const A = { token: 'tok', mailbox: 'me' };
const GEHEIM = { snippet: 'GEHEIM Auszug', payload: { headers: [{ name: 'Subject', value: 'GEHEIM' }] }, raw: 'R0VIRUlN', labelIds: ['Label_7'], headers: [{ name: 'From', value: 'geheim@example.test' }] };

/** Gmail-Attrappe: history liefert die übergebene Antwort (Vorgabe mit eingeschmuggeltem Inhalt), Mails tragen Labels. */
function fake({ history, status = 200 } = {}) {
  const log = [];
  const fetchImpl = async (url, init) => {
    log.push({ url, method: init?.method });
    const u = new URL(url);
    const p = u.pathname.split('/').slice(5).join('/');
    const mid = decodeURIComponent(p.split('/')[1] ?? '');
    const body = p === 'labels' ? { labels: [{ id: 'INBOX', name: 'INBOX' }, { id: 'Label_7', name: 'agent-no-read' }] }
      : p === 'history' ? (history ?? {
        history: [
          { id: '101', ...GEHEIM, messages: [{ id: 'm1', threadId: 't1', ...GEHEIM }], messagesAdded: [{ message: { id: 'm1', threadId: 't1', ...GEHEIM } }] },
          { id: '102', labelsAdded: [{ message: { id: 'm2', threadId: 't2', ...GEHEIM }, labelIds: ['Label_7'] }], labelsRemoved: [{ message: { id: 'm3', threadId: 't3' }, labelIds: ['INBOX'] }] },
          { id: '103', messagesDeleted: [{ message: { id: 'm4', threadId: 't4', snippet: 'GEHEIM' } }] },
        ],
        historyId: '200', nextPageToken: '0815', snippet: 'GEHEIM oben', payload: { body: 'GEHEIM' },
      })
        : /^messages\/[^/]+$/.test(p) ? { id: mid, labelIds: mid === 'm2' ? ['Label_7'] : ['INBOX'], payload: { headers: [] } } : {};
    if (p === 'history' && status !== 200) return { ok: false, status, json: async () => ({ error: { message: 'Requested entity was not found.' } }) };
    return { ok: true, status: 200, json: async () => body };
  };
  return { fetchImpl, log };
}
const historyCalls = (f) => f.log.filter((c) => new URL(c.url).pathname.endsWith('/history'));
const P = { startHistoryId: '100', historyTypes: ['messageAdded', 'messageDeleted', 'labelAdded', 'labelRemoved'], maxResults: 500, pageToken: '0815' };

test('history: Pfad zugelassen, ein GET, fields vom Wächter erzwungen (auch gegen einen anderen Wert des Aufrufers)', async () => {
  const f = fake();
  await gmailGet({ ...A, path: 'history', params: { ...P, fields: 'history(messages(snippet,payload)),historyId' }, fetchImpl: f.fetchImpl });
  const calls = historyCalls(f);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].method, 'GET');
  const sp = new URL(calls[0].url).searchParams;
  assert.deepEqual(sp.getAll('fields'), [HISTORY_FIELDS], 'genau ein fields, das des Wächters');
  assert.equal(HISTORY_FIELDS, 'history(id,messagesAdded/message(id,threadId),messagesDeleted/message(id,threadId),labelsAdded/message(id,threadId),labelsRemoved/message(id,threadId)),historyId,nextPageToken');
  assert.ok(!/snippet|payload|labelIds|raw|headers/.test(HISTORY_FIELDS));
  assert.equal(sp.get('startHistoryId'), '100');
  assert.deepEqual(sp.getAll('historyTypes'), P.historyTypes);
  assert.equal(sp.get('maxResults'), '500');
  assert.equal(sp.get('pageToken'), '0815');
  assert.deepEqual([...new Set([...sp.keys()])].sort(), ['fields', 'historyTypes', 'maxResults', 'pageToken', 'startHistoryId']);
});

test('history: Antwort mit eingeschmuggeltem Inhalt kommt nur mit IDs heraus', async () => {
  const f = fake();
  const j = await gmailGet({ ...A, path: 'history', params: { startHistoryId: '100' }, fetchImpl: f.fetchImpl });
  assert.deepEqual(j, {
    history: [
      { id: '101', messagesAdded: [{ message: { id: 'm1', threadId: 't1' } }] },
      { id: '102', labelsAdded: [{ message: { id: 'm2', threadId: 't2' } }], labelsRemoved: [{ message: { id: 'm3', threadId: 't3' } }] },
      { id: '103', messagesDeleted: [{ message: { id: 'm4', threadId: 't4' } }] },
    ],
    historyId: '200',
    nextPageToken: '0815',
  });
  assert.ok(!/GEHEIM|snippet|payload|labelIds|raw|headers/.test(JSON.stringify(j)));
  // ohne Änderungen lässt Gmail history weg; ohne weitere Seite nextPageToken
  // Eintrag ohne eine der vier Arten betrifft nichts Angefragtes: bleibt mit seiner id stehen
  const nurId = fake({ history: { history: [{ id: '7', messages: [{ id: 'm9', threadId: 't9', snippet: 'GEHEIM' }] }], historyId: '8' } });
  assert.deepEqual(await gmailGet({ ...A, path: 'history', params: { startHistoryId: '6' }, fetchImpl: nurId.fetchImpl }), { history: [{ id: '7' }], historyId: '8' });
  const leer = fake({ history: { historyId: 300 } });
  assert.deepEqual(await gmailGet({ ...A, path: 'history', params: { startHistoryId: '200' }, fetchImpl: leer.fetchImpl }), { historyId: '300' }, 'IDs immer als Text');
  const zahl = fake({ history: { history: [{ id: 7, messagesAdded: [{ message: { id: 'm1', threadId: 't1' } }] }], historyId: 8 } });
  assert.deepEqual(await gmailGet({ ...A, path: 'history', params: { startHistoryId: '6' }, fetchImpl: zahl.fetchImpl }), { history: [{ id: '7', messagesAdded: [{ message: { id: 'm1', threadId: 't1' } }] }], historyId: '8' });
});

test('history: IDs gesperrter Mails sind kein Inhalt; deren Abruf bleibt gesperrt', async () => {
  const f = fake();
  const j = await gmailGet({ ...A, path: 'history', params: { startHistoryId: '100' }, fetchImpl: f.fetchImpl });
  assert.equal(j.history[1].labelsAdded[0].message.id, 'm2');
  await assert.rejects(getMessage({ ...A, id: 'm2', format: 'full', fetchImpl: f.fetchImpl }), GmailBlockedError);
  await assert.rejects(gmailGet({ ...A, path: 'messages/m2', params: { format: 'full' }, fetchImpl: f.fetchImpl }), GmailBlockedError);
});

test('history: andere Pfade unter history gesperrt, mit festem Fehlercode und unverändertem Text', async () => {
  const f = fake();
  for (const path of ['history/1', 'history/1/x', 'history?startHistoryId=1', 'History', 'history/', 'historys']) {
    await assert.rejects(gmailGet({ ...A, path, params: { startHistoryId: '1' }, fetchImpl: f.fetchImpl }),
      (e) => e instanceof GmailReadError && e.code === GMAIL_PATH_NOT_ALLOWED && e.status == null && /^Gmail: Lesepfad .* nicht erlaubt$/.test(e.message), path);
  }
  // Text, auf den die Support-App (S41, GUARD_NO_HISTORY) bisher prüft, bleibt für abgelehnte Pfade gleich
  await assert.rejects(gmailGet({ ...A, path: 'threads', fetchImpl: f.fetchImpl }), (e) => e.code === GMAIL_PATH_NOT_ALLOWED && e.message === 'Gmail: Lesepfad threads nicht erlaubt');
  assert.equal(f.log.length, 0, 'nichts abgerufen');
});

test('history: andere Parameter und ungültige Werte gesperrt, vor jedem Abruf', async () => {
  const f = fake();
  const bad = [
    {},                                                 // startHistoryId fehlt
    { startHistoryId: '1 OR 2' }, { startHistoryId: '' }, { startHistoryId: ['1', '2'] }, { startHistoryId: -1 },
    { startHistoryId: '1', labelId: 'Label_7' },          // Filter auf ein Label: nicht freigegeben
    { startHistoryId: '1', q: 'from:x' }, { startHistoryId: '1', format: 'full' }, { startHistoryId: '1', metadataHeaders: ['Subject'] },
    { startHistoryId: '1', prettyPrint: 'true' }, { startHistoryId: '1', alt: 'media' }, { startHistoryId: '1', key: 'x' },
    { startHistoryId: '1', historyTypes: 'messageRead' }, { startHistoryId: '1', historyTypes: ['messageAdded', 'x'] }, { startHistoryId: '1', historyTypes: [] },
    { startHistoryId: '1', maxResults: 501 }, { startHistoryId: '1', maxResults: 0 }, { startHistoryId: '1', maxResults: '5x' }, { startHistoryId: '1', maxResults: 1.5 },
    { startHistoryId: '1', pageToken: 'a&b=c' }, { startHistoryId: '1', pageToken: '' }, { startHistoryId: '1', pageToken: ['1', '2'] },
    // Codex S43: Array mit Löchern, verschachtelt, Komma-Liste, kodiert, eigener __proto__-Schlüssel, URLSearchParams
    { startHistoryId: '1', historyTypes: new Array(1) }, { startHistoryId: '1', historyTypes: ['messageAdded', , 'labelAdded'] }, // eslint-disable-line no-sparse-arrays
    { startHistoryId: '1', historyTypes: [['messageAdded']] }, { startHistoryId: '1', historyTypes: 'messageAdded,messageDeleted' },
    { startHistoryId: '100%26fields%3D*' }, { startHistoryId: '1', 'label%49d': 'x' },
    JSON.parse('{"startHistoryId":"1","__proto__":{"labelId":"Label_7"}}'),
    new URLSearchParams('startHistoryId=1&labelId=Label_7'), { startHistoryId: new String('1') }, // eslint-disable-line no-new-wrappers
  ];
  for (const params of bad) {
    await assert.rejects(gmailGet({ ...A, path: 'history', params, fetchImpl: f.fetchImpl }),
      (e) => e instanceof GmailReadError && e.code === GMAIL_PARAM_NOT_ALLOWED && e.status == null, JSON.stringify(params));
  }
  assert.equal(f.log.length, 0, 'nichts abgerufen');
  // erlaubt: einzelner historyTypes als Text, maxResults als Text, null/undefined wie weggelassen
  await gmailGet({ ...A, path: 'history', params: { startHistoryId: 7, historyTypes: 'messageAdded', maxResults: '10', pageToken: undefined, fields: null }, fetchImpl: f.fetchImpl });
  assert.equal(historyCalls(f).length, 1);
});

test('history: Gmail-Fehler bleiben erkennbar (404 abgelaufene historyId → Status 404, Rückfall möglich)', async () => {
  const f = fake({ status: 404 });
  await assert.rejects(gmailGet({ ...A, path: 'history', params: { startHistoryId: '1' }, fetchImpl: f.fetchImpl }), (e) => e instanceof GmailReadError && e.status === 404 && e.code == null);
});

test('history: kaputte Antwort → Fehler (fail-closed), nie „keine Änderung“', async () => {
  const bad = [
    { history: { id: '1' }, historyId: '5' },
    { history: [null], historyId: '5' },
    { history: [{ id: '1', messagesAdded: { message: { id: 'm1', threadId: 't1' } } }], historyId: '5' },
    { history: [{ id: '1', messagesAdded: [{ message: { id: 'm1' } }] }], historyId: '5' },
    { history: [{ id: '1', messagesAdded: [{ message: { id: 'm1', threadId: '../x' } }] }], historyId: '5' },
    { history: [{ id: '1', labelsRemoved: [{}] }], historyId: '5' },
    { history: [{ id: { x: 1 }, messagesAdded: [] }], historyId: '5' },
    { history: [{}], historyId: '5' },                                                     // Codex S43: Eintrag ohne id
    { history: [{ messagesAdded: [{ message: { id: 'm1', threadId: 't1' } }] }], historyId: '5' },
    { history: [], historyId: 'abc' },
    { history: [] },
    { history: [], historyId: '5', nextPageToken: 7 },
    { history: [], historyId: '5', nextPageToken: '' },
  ];
  for (const history of bad) {
    const f = fake({ history });
    // fester Code (reviewer S43): die Support-App erkennt eine kaputte Liste daran und fällt auf die Suche zurück; Präfix
    // wie in access-client#12, damit eine App, die noch am Text prüft, ihn ebenso erkennt
    await assert.rejects(gmailGet({ ...A, path: 'history', params: { startHistoryId: '1' }, fetchImpl: f.fetchImpl }),
      (e) => e instanceof GmailReadError && e.code === GMAIL_HISTORY_INVALID && e.status == null && /^Gmail-Verlaufsliste \(history\): /.test(e.message), JSON.stringify(history));
  }
});
